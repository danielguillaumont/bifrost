"""Forseti: each test pins one rule of AWS's documented policy evaluation logic."""

import pytest

from bifrost.forseti import PolicyError, Request, evaluate

ACCT = "123456789012"
HODR = f"arn:aws:iam::{ACCT}:user/hodr"
VAULT = "arn:aws:s3:::asgard-baldr-vault"


def allow(action, resource="*", **extra):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource, **extra}]}


def deny(action, resource="*", **extra):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": action, "Resource": resource, **extra}]}


def req(action, resource="*", principal=HODR, **ctx):
    return Request(principal, action, resource, ctx)


def test_implicit_deny_when_nothing_allows():
    d = evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[allow("s3:ListBucket")])
    assert not d and d.effect == "ImplicitDeny"


def test_wildcards_actions_case_insensitive_resources_case_sensitive():
    pol = [allow("S3:Get*", f"{VAULT}/app/*")]
    assert evaluate(req("s3:getobject", f"{VAULT}/app/x.json"), identity=pol)
    assert not evaluate(req("s3:GetObject", f"{VAULT}/APP/x.json"), identity=pol)
    assert evaluate(req("s3:GetObject", f"{VAULT}/app/a"), identity=[allow("s3:GetObjec?", f"{VAULT}/app/?")])


def test_explicit_deny_beats_any_allow():
    d = evaluate(req("iam:PutUserPolicy", HODR), identity=[allow("*"), deny("iam:*")])
    assert d.effect == "ExplicitDeny"


def test_not_action_and_not_resource():
    everything_but_iam = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
    assert evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[everything_but_iam])
    assert not evaluate(req("iam:CreateUser", "*"), identity=[everything_but_iam])
    not_vault = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "NotResource": [f"{VAULT}", f"{VAULT}/*"]}]}
    assert not evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[not_vault])
    assert evaluate(req("s3:GetObject", "arn:aws:s3:::other/a"), identity=[not_vault])


def test_get_caller_identity_cannot_be_denied():
    assert evaluate(req("sts:GetCallerIdentity"), identity=[deny("*")], scps=[deny("*")])


def test_scp_is_a_ceiling_not_a_grant():
    full_access = allow("*")
    assert not evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[], scps=[full_access])
    assert evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[allow("s3:*")], scps=[full_access])
    no_s3 = allow("ec2:*")
    d = evaluate(req("s3:GetObject", f"{VAULT}/a"), identity=[allow("*")], scps=[no_s3])
    assert d.effect == "ImplicitDeny" and "SCP" in d.reason


def test_permissions_boundary_caps_identity_policies():
    d = evaluate(req("iam:CreateUser"), identity=[allow("*")], boundary=allow(["s3:*", "kms:*"]))
    assert not d and "boundary" in d.reason
    assert evaluate(req("s3:PutObject", f"{VAULT}/a"), identity=[allow("*")], boundary=allow("s3:*"))


def test_resource_policy_naming_the_caller_grants_without_identity_policy():
    bucket = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": HODR}, "Action": "s3:GetObject", "Resource": f"{VAULT}/*"}]}
    assert evaluate(req("s3:GetObject", f"{VAULT}/a"), resource=[bucket])


def test_account_principal_delegates_to_identity_policies():
    key_policy = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
                                 "Action": "kms:*", "Resource": "*"}]}
    assert not evaluate(req("kms:Decrypt"), resource=[key_policy])
    assert evaluate(req("kms:Decrypt"), resource=[key_policy], identity=[allow("kms:Decrypt")])


def test_role_trust_with_session_arns_and_paths():
    trust = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:role/service/freyr"},
                            "Action": "sts:AssumeRole"}]}
    session = f"arn:aws:sts::{ACCT}:assumed-role/freyr/i-0abc"
    assert evaluate(Request(session, "sts:AssumeRole", f"arn:aws:iam::{ACCT}:role/x"), resource=[trust])
    assert not evaluate(req("sts:AssumeRole", f"arn:aws:iam::{ACCT}:role/x"), resource=[trust])


def test_condition_logic_keys_and_values():
    pol = [allow("s3:GetObject", "*", Condition={
        "StringEquals": {"aws:RequestedRegion": ["ca-central-1", "ca-west-1"]},   # values: OR
        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},                               # operators: AND
    })]
    assert evaluate(req("s3:GetObject", **{"aws:RequestedRegion": "ca-west-1", "aws:SourceIp": "10.1.2.3"}), identity=pol)
    assert not evaluate(req("s3:GetObject", **{"aws:RequestedRegion": "us-east-1", "aws:SourceIp": "10.1.2.3"}), identity=pol)
    assert not evaluate(req("s3:GetObject", **{"aws:RequestedRegion": "ca-west-1", "aws:SourceIp": "203.0.113.66"}), identity=pol)


def test_missing_keys_negated_operators_and_if_exists():
    perimeter = deny("*", Condition={"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}})
    # Absent key + negated operator -> the condition is TRUE (the deny applies)
    assert evaluate(req("s3:ListBucket"), identity=[allow("*"), perimeter]).effect == "ExplicitDeny"
    assert evaluate(req("s3:ListBucket", **{"aws:SourceIp": "10.20.5.9"}), identity=[allow("*"), perimeter])
    # Absent key + positive operator -> FALSE; with IfExists -> TRUE
    assert not evaluate(req("s3:ListBucket"), identity=[allow("*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})])
    assert evaluate(req("s3:ListBucket"), identity=[allow("*", Condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}})])


def test_null_operator():
    pol = [allow("iam:CreateRole", Condition={"Null": {"iam:PermissionsBoundary": "false"}})]
    assert not evaluate(req("iam:CreateRole"), identity=pol)
    assert evaluate(req("iam:CreateRole", **{"iam:PermissionsBoundary": "arn:x"}), identity=pol)


def test_set_operators():
    tags_ok = [allow("ec2:CreateTags", Condition={"ForAllValues:StringEquals": {"aws:TagKeys": ["owner", "cost-center"]}})]
    assert evaluate(req("ec2:CreateTags", **{"aws:TagKeys": ["owner"]}), identity=tags_ok)
    assert not evaluate(req("ec2:CreateTags", **{"aws:TagKeys": ["owner", "access-tier"]}), identity=tags_ok)
    any_admin = [deny("*", Condition={"ForAnyValue:StringLike": {"aws:TagKeys": ["access-*"]}})]
    assert evaluate(req("ec2:CreateTags", **{"aws:TagKeys": ["owner", "access-tier"]}), identity=tags_ok + any_admin).effect == "ExplicitDeny"


def test_arn_numeric_and_date_operators():
    pol = [allow("*", Condition={"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/asgard/*"}})]
    assert evaluate(Request(f"arn:aws:iam::{ACCT}:role/asgard/deploy", "s3:ListBucket"), identity=pol)
    assert not evaluate(Request(f"arn:aws:iam::{ACCT}:role/other/deploy", "s3:ListBucket"), identity=pol)
    days = [allow("kms:ScheduleKeyDeletion", Condition={"NumericGreaterThanEquals": {"kms:ScheduleKeyDeletionPendingWindowInDays": 30}})]
    assert not evaluate(req("kms:ScheduleKeyDeletion", **{"kms:ScheduleKeyDeletionPendingWindowInDays": "7"}), identity=days)
    before = [allow("s3:GetObject", Condition={"DateLessThan": {"aws:CurrentTime": "2027-01-01T00:00:00Z"}})]
    assert evaluate(req("s3:GetObject", **{"aws:CurrentTime": "2026-12-17T10:00:00Z"}), identity=before)


def test_policy_variables():
    own_prefix = [allow("s3:PutObject", f"{VAULT}/home/${{aws:username}}/*")]
    assert evaluate(req("s3:PutObject", f"{VAULT}/home/hodr/notes.txt"), identity=own_prefix)
    assert not evaluate(req("s3:PutObject", f"{VAULT}/home/freyr/notes.txt"), identity=own_prefix)
    # An unresolvable variable never matches (a role session has no aws:username)
    role = Request(f"arn:aws:sts::{ACCT}:assumed-role/x/s", "s3:PutObject", f"{VAULT}/home/x/a")
    assert not evaluate(role, identity=own_prefix)


def test_unknown_operator_is_rejected():
    with pytest.raises(PolicyError):
        evaluate(req("s3:GetObject"), identity=[allow("*", Condition={"StringSorta": {"a": "b"}})])

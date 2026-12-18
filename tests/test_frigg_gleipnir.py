"""Frigg (attack paths) and Gleipnir (guardrail replay), on hand-built IAM and real plans."""

import json

from bifrost import frigg, gleipnir, heimdall
from bifrost.model import Resource, from_plan, parse_policy

ACCT = "123456789012"
ALLOW = lambda action, resource="*": parse_policy({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})
HODR_LEGACY = parse_policy({"Statement": [
    {"Sid": "ReadIdentity", "Effect": "Allow", "Action": ["iam:Get*", "iam:List*"], "Resource": "*"},
    {"Sid": "SelfServiceFixes", "Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"},
]})


def user(name, inline=None, tags=None, path="/"):
    return Resource("iam_user", name, f"arn:aws:iam::{ACCT}:user{path}{name}",
                    {"path": path, "inline": inline or {}, "attached": [], "access_keys": [{"status": "Active"}]},
                    tags or {}, "live")


def role(name, trust, inline=None, path="/service/", boundary=None, boundary_arn=None):
    return Resource("iam_role", name, f"arn:aws:iam::{ACCT}:role{path}{name}",
                    {"path": path, "inline": inline or {}, "attached": [], "trust": parse_policy(trust),
                     "boundary": boundary, "boundary_arn": boundary_arn}, {}, "live")


def test_self_escalation_is_a_critical_path_with_a_choke_point():
    report = frigg.analyze([user("hodr", {"legacy-ops": HODR_LEGACY}), user("reader", {"ro": ALLOW("s3:GetObject")})])
    assert len(report["findings"]) == 1
    path = report["findings"][0]
    assert path["severity"] == "critical" and path["sink"] == "admin" and path["start"] == "hodr"
    assert path["hops"][0]["via"] == "iam:PutUserPolicy on itself"
    assert report["choke_points"][0]["grant"] == "hodr: inline policy 'legacy-ops'/SelfServiceFixes"


def test_minting_another_users_key_is_lateral_movement_to_admin():
    report = frigg.analyze([
        user("helpdesk", {"keys": ALLOW("iam:CreateAccessKey", f"arn:aws:iam::{ACCT}:user/admin-bob")}),
        user("admin-bob", {"all": ALLOW("*")}),
    ])
    helpdesk = next(p for p in report["findings"] if p["start"] == "helpdesk")
    assert [h["to"] for h in helpdesk["hops"]] == ["admin-bob"] and helpdesk["sink"] == "admin"


def test_role_trust_and_identity_policy_both_matter():
    trust_account = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
    admin_role = role("ops-admin", trust_account, {"all": ALLOW("*")}, path="/")
    can_assume = frigg.analyze([user("dev", {"assume": ALLOW("sts:AssumeRole")}), admin_role])
    cannot = frigg.analyze([user("dev", {"none": ALLOW("s3:ListBucket")}), admin_role])
    assert any(p["start"] == "dev" and p["sink"] == "admin" for p in can_assume["findings"])
    assert not any(p["start"] == "dev" for p in cannot["findings"])


def test_a_permissions_boundary_caps_what_a_pipeline_can_create():
    bound_arn = f"arn:aws:iam::{ACCT}:policy/asgard/boundary"
    boundary = ALLOW("s3:GetObject", "arn:aws:s3:::asgard-baldr-vault/app/*")
    create = parse_policy({"Statement": [{"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy"],
                                          "Resource": f"arn:aws:iam::{ACCT}:role/service/*",
                                          "Condition": {"StringEquals": {"iam:PermissionsBoundary": bound_arn}}}]})
    trust = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    bounded = [role("deployer", trust, {"deploy": create}, path="/asgard/"),
               role("app", trust, {}, boundary=boundary, boundary_arn=bound_arn)]
    report = frigg.analyze(bounded)
    assert report["findings"] == []  # can create workload roles, but only inside the boundary
    unbounded = [role("deployer", trust, {"deploy": ALLOW(["iam:CreateRole", "iam:PutRolePolicy"])}, path="/asgard/")]
    assert any(p["sink"] == "admin" for p in frigg.analyze(unbounded)["findings"])


def test_plans_main_is_clean_and_lokis_pr_opens_a_path_from_any_github_repo(plan_asgard, plan_loki_pr):
    main = frigg.analyze(from_plan(plan_asgard))
    pr = frigg.analyze(from_plan(plan_loki_pr))
    assert main["findings"] == []
    opened = frigg.new_paths(main, pr)
    assert [(p["entry"], p["start"], p["sink"]) for p in opened] == [("ANY GitHub repository", "partner-ci", "admin")]
    gate = heimdall.scan_plan(plan_loki_pr)
    assert any(f["law"] == "FRIGG-01" and f["resource"] == "iam_role:partner-ci" for f in gate["findings"])


def test_the_guardrails_close_the_path():
    resources = [user("hodr", {"legacy-ops": HODR_LEGACY})]
    assert frigg.analyze(resources)["findings"]
    assert frigg.Graph(resources, scps=gleipnir.load()).analyze()["findings"] == []


# --------------------------------------------------------------------------
# Gleipnir
# --------------------------------------------------------------------------

def ct(event_name, source, user_arn, ip, key="AKIAX", region="ca-central-1", error=None, **params):
    e = {"eventTime": "2026-12-17T10:00:00.000Z", "eventSource": f"{source}.amazonaws.com", "eventName": event_name,
         "awsRegion": region, "sourceIPAddress": ip, "eventID": f"{event_name}-{ip}-{region}-{key}",
         "userIdentity": {"type": "IAMUser", "arn": user_arn, "accessKeyId": key, "accountId": ACCT},
         "requestParameters": params or None}
    if error:
        e["errorCode"] = error
    return e


HODR = f"arn:aws:iam::{ACCT}:user/hodr"
DEPLOY_SESSION = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT}:assumed-role/bifrost-deploy/gh-run",
                  "accessKeyId": "ASIADEPLOY", "accountId": ACCT,
                  "sessionContext": {"sessionIssuer": {"arn": f"arn:aws:iam::{ACCT}:role/asgard/bifrost-deploy"}}}


def test_every_scp_is_valid_and_fits_the_size_quota():
    scps = gleipnir.load()
    assert len(scps) == 8
    for name, doc in scps:
        assert doc["Version"] == "2012-10-17", name
        assert gleipnir.size(doc) <= gleipnir.SCP_SIZE_LIMIT, name
        assert all(st["Effect"] == "Deny" for st in doc["Statement"]), f"{name}: deny-list SCPs only"


def test_replay_blocks_the_attacker_and_breaks_nothing_legitimate():
    scps = gleipnir.load()
    deploy = ct("StopLogging", "cloudtrail", "x", "10.20.0.10", key="ASIADEPLOY", name="asgard-trail")
    deploy["userIdentity"] = DEPLOY_SESSION
    events = [
        ct("ListBuckets", "s3", HODR, "10.20.5.9", key="AKIAHODR"),                     # hodr at the office
        deploy,                                                                         # the pipeline may manage the trail
        ct("GetCallerIdentity", "sts", HODR, "203.0.113.66", key="AKIAHODR"),           # cannot be denied
        ct("PutUserPolicy", "iam", HODR, "203.0.113.66", key="AKIAHODR", userName="hodr"),
        ct("StopLogging", "cloudtrail", HODR, "10.20.5.9", key="AKIAHODR", name="asgard-trail"),  # from the VPN, still stopped
        ct("DescribeInstances", "ec2", HODR, "203.0.113.66", key="AKIAHODR", region="us-east-1"),
    ]
    events[4]["sourceIPAddress"] = "203.0.113.66"
    result = gleipnir.replay(events, scps, {"AKIAHODR"}, {"203.0.113.66"})
    assert result["legit_calls"] == 2 and result["legit_broken"] == 0
    assert result["attack_let_through"] == ["sts:GetCallerIdentity"]
    by = {g["name"]: g for g in result["guardrails"]}
    assert by["04-iam-changes-through-pipeline"]["attack_calls_blocked"] == 1
    assert by["02-protect-audit-trail"]["attack_calls_blocked"] == 1
    assert by["05-data-residency"]["attack_calls_blocked"] == 1


def test_a_guardrail_that_would_break_production_is_caught(tmp_path):
    (tmp_path / "bad.json").write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]}), encoding="utf-8")
    events = [ct("ListBuckets", "s3", HODR, "10.20.5.9", key="AKIAHODR")]
    result = gleipnir.replay(events, gleipnir.load(tmp_path), set(), set())
    assert result["legit_broken"] == 1 and result["guardrails"][0]["broken"][0]["action"] == "s3:ListAllMyBuckets"


def test_aws_service_calls_are_never_subject_to_scps():
    e = ct("AssumeRole", "sts", "x", "ec2.amazonaws.com")
    e["userIdentity"] = {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}
    assert gleipnir.to_request(e) is None

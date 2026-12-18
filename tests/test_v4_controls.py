"""The controls Ragnarök asked for: detections MUN-10..15, guardrails 06/07 and the RCP,
the trust-policy rule in Forseti, Frigg's new edges, and the pull-request diff."""

import json

from bifrost import forseti, frigg, gleipnir, heimdall, muninn, ragnarok, realm
from bifrost.model import from_plan, parse_policy
from test_frigg_gleipnir import ACCT, ALLOW, DEPLOY_SESSION, ct, role, user
from test_muninn import ev

INSTANCE = "i-0f4e7a9c2b1d3e5f6"
APP_ROLE = f"arn:aws:iam::{ACCT}:role/service/freyr-app"
EC2_TRUST = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
VAULT_READ = ALLOW("s3:GetObject", f"arn:aws:s3:::{realm.VAULT_BUCKET}/app/*")


def fired(events, detection):
    return [a for a in muninn.detect(events) if a.detection == detection]


def instance_call(event_name, ip, source="s3", **params):
    e = ct(event_name, source, APP_ROLE, ip, key="ASIAAPP")
    e["requestParameters"] = params or None
    e["userIdentity"] = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT}:assumed-role/freyr-app/{INSTANCE}",
                         "accessKeyId": "ASIAAPP", "accountId": ACCT,
                         "sessionContext": {"sessionIssuer": {"type": "Role", "arn": APP_ROLE}}}
    return e


# --------------------------------------------------------------------------
# Detections
# --------------------------------------------------------------------------
def test_mun10_instance_credentials_from_the_internet_but_not_from_the_app():
    assert fired([instance_call("GetObject", "198.51.100.23", bucketName=realm.VAULT_BUCKET)], "MUN-10")
    assert not fired([instance_call("GetObject", realm.IP_APP, bucketName=realm.VAULT_BUCKET)], "MUN-10")


def test_mun11_bucket_policy_to_an_outside_account_but_not_inside_or_from_the_pipeline():
    def policy(principal):
        return {"Statement": [{"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": "*"}]}
    outside = ev("PutBucketPolicy", bucketName=realm.VAULT_BUCKET, bucketPolicy=policy({"AWS": "arn:aws:iam::999999999999:root"}))
    public = ev("PutBucketPolicy", bucketName=realm.VAULT_BUCKET, bucketPolicy=policy("*"))
    inside = ev("PutBucketPolicy", bucketName=realm.VAULT_BUCKET, bucketPolicy=policy({"AWS": APP_ROLE}))
    pipeline = ev("PutBucketPolicy", ip=realm.IP_TERRAFORM, ua="Terraform/1.17.1", bucketName=realm.VAULT_BUCKET,
                  bucketPolicy=policy("*"))
    weakened = ev("PutBucketPublicAccessBlock", bucketName=realm.VAULT_BUCKET,
                  PublicAccessBlockConfiguration={"BlockPublicAcls": True, "BlockPublicPolicy": False})
    public_acl = ev("PutBucketAcl", bucketName=realm.VAULT_BUCKET, **{"x-amz-acl": "public-read"})
    assert len(fired([outside, public, inside, pipeline, weakened, public_acl], "MUN-11")) == 4


def test_mun12_trust_policy_changes_outside_the_pipeline():
    assert fired([ev("UpdateAssumeRolePolicy", roleName="freyr-app")], "MUN-12")
    assert not fired([ev("UpdateAssumeRolePolicy", ip=realm.IP_TERRAFORM, ua="Terraform/1.17.1", roleName="freyr-app")], "MUN-12")


def test_mun13_only_the_security_rules_and_topic_count():
    assert fired([ev("DisableRule", name="muninn-mun-03-admin-granted")], "MUN-13")
    assert fired([ev("RemoveTargets", rule="muninn-mun-04-logging-tampered")], "MUN-13")
    assert not fired([ev("DisableRule", name="nightly-cost-report")], "MUN-13")


def test_mun14_a_new_keys_first_call_from_the_internet_but_not_a_known_key_travelling():
    assert fired([ev("ListUsers", key="AKIAMINTED", ip="203.0.113.67")], "MUN-14")
    assert not fired([ev("ListUsers", key="AKIAHODR"), ev("ListUsers", key="AKIAHODR", ip="203.0.113.67", sec=60)], "MUN-14")


def test_mun15_workload_role_assumed_by_a_person_but_not_by_its_service():
    assert fired([ev("AssumeRole", roleArn=APP_ROLE, roleSessionName="debug")], "MUN-15")
    svc = ev("AssumeRole", roleArn=APP_ROLE, roleSessionName=INSTANCE)
    svc["userIdentity"] = {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}
    assert not fired([svc], "MUN-15")


def test_every_detection_has_a_unique_id_and_valid_tactic():
    ids = [d.id for d in muninn.DETECTIONS]
    assert len(ids) == len(set(ids)) == 16
    assert all(d.tactic in muninn.TACTIC_ORDER for d in muninn.DETECTIONS)


# --------------------------------------------------------------------------
# Guardrails
# --------------------------------------------------------------------------
def test_scp06_instance_credentials_only_work_inside_their_vpc():
    scp = [s for s in gleipnir.load() if s[0].startswith("06")]
    inside = gleipnir.to_request(instance_call("GetObject", realm.IP_APP, bucketName=realm.VAULT_BUCKET, key="app/x"))
    stolen = gleipnir.to_request(instance_call("GetObject", "198.51.100.23", bucketName=realm.VAULT_BUCKET, key="app/x"))
    assert gleipnir.check(inside, scp)
    assert not gleipnir.check(stolen, scp)
    # the user's own key from the VPN carries no instance ARN: guardrail 06 doesn't apply to it
    assert gleipnir.check(gleipnir.to_request(ct("ListBuckets", "s3", f"arn:aws:iam::{ACCT}:user/hodr", realm.IP_HODR)), scp)


def test_scp07_bucket_exposure_only_through_the_pipeline():
    scp = [s for s in gleipnir.load() if s[0].startswith("07")]
    insider = ct("PutBucketPolicy", "s3", f"arn:aws:iam::{ACCT}:user/analytics-etl", "10.20.6.31", bucketName=realm.VAULT_BUCKET)
    pipeline = dict(insider, userIdentity=DEPLOY_SESSION)
    assert not gleipnir.check(gleipnir.to_request(insider), scp)
    assert gleipnir.check(gleipnir.to_request(pipeline), scp)


def test_scp05_lets_only_the_iam_forwarder_rule_live_in_us_east_1():
    scp = [s for s in gleipnir.load() if s[0].startswith("05")]
    forward = ct("PutRule", "events", DEPLOY_SESSION["arn"], realm.IP_TERRAFORM, region="us-east-1",
                 name="muninn-iam-forward-to-ca-central-1")
    other = ct("PutRule", "events", DEPLOY_SESSION["arn"], realm.IP_TERRAFORM, region="us-east-1", name="crypto-miner-trigger")
    home = ct("PutRule", "events", DEPLOY_SESSION["arn"], realm.IP_TERRAFORM, name="crypto-miner-trigger")
    assert gleipnir.check(gleipnir.to_request(forward), scp)
    assert not gleipnir.check(gleipnir.to_request(other), scp)
    assert gleipnir.check(gleipnir.to_request(home), scp)


def test_scp07_stops_the_rewrite_and_the_rcp_makes_it_harmless_anyway():
    etl = user("analytics-etl", {"etl": ALLOW("s3:PutBucketPolicy", f"arn:aws:s3:::{realm.VAULT_BUCKET}")})
    open_ = frigg.Graph([etl]).analyze()
    assert [p["sink"] for p in open_["findings"]] == ["vault-read", "vault-write"]
    assert "outside account" in open_["findings"][0]["summary"]
    assert frigg.Graph([etl], scps=gleipnir.load()).analyze()["findings"] == []       # SCP 07: no rewrite
    # defence in depth: even if the policy IS rewritten (pipeline hijack, break-glass misuse), the RCP
    # still refuses identities outside the organization, which no SCP can do
    assert frigg.Graph([etl], rcps=gleipnir.load_rcps()).analyze()["findings"] == []
    for name, doc in gleipnir.load_rcps():
        assert gleipnir.size(doc) <= gleipnir.SCP_SIZE_LIMIT and all(st["Principal"] == "*" for st in doc["Statement"]), name


# --------------------------------------------------------------------------
# Forseti and Frigg
# --------------------------------------------------------------------------
def test_an_identity_policy_alone_never_assumes_a_role():
    req = forseti.Request(f"arn:aws:iam::{ACCT}:user/sigrun", "sts:AssumeRole", APP_ROLE)
    trust = [("trust", parse_policy(EC2_TRUST))]
    assert not forseti.evaluate(req, identity=[ALLOW("sts:AssumeRole")], resource=trust)
    trusting = parse_policy({"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:user/sigrun"},
                                            "Action": "sts:AssumeRole"}]})
    assert forseti.evaluate(req, identity=[ALLOW("sts:AssumeRole")], resource=[("trust", trusting)])


def test_a_trust_rewrite_into_a_bounded_role_is_an_escalation_in_v4_only():
    contractor = user("contractor", {"c": ALLOW(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"])})
    app = role("freyr-app", EC2_TRUST, {"data": VAULT_READ}, boundary=VAULT_READ, boundary_arn=f"arn:aws:iam::{ACCT}:policy/asgard/b")
    v4 = frigg.Graph([contractor, app]).analyze()
    v3 = frigg.Graph([contractor, app], rules="v3").analyze()
    assert [(p["start"], p["sink"], p["severity"]) for p in v4["findings"]] == [("contractor", "vault-read", "high")]
    assert v3["findings"] == []


# --------------------------------------------------------------------------
# The pull-request view and the Ragnarök gate
# --------------------------------------------------------------------------
def test_the_pr_diff_shows_only_what_the_change_adds(plan_asgard, plan_loki_pr):
    base, head = heimdall.scan_plan(plan_asgard), heimdall.scan_plan(plan_loki_pr)
    delta = heimdall.diff(base, head)
    assert [p["start"] for p in delta["new_paths"]] == ["partner-ci"] and not delta["fixed_findings"]
    assert all(f["address"].startswith(("aws_iam_role.partner_ci", "aws_s3_bucket.partner_share", "aws_security_group.partner"))
               for f in delta["new_findings"])
    comment = heimdall.to_comment(head, delta)
    assert comment.startswith(heimdall.COMMENT_MARKER) and "ANY GitHub repository" in comment
    assert heimdall.diff(base, base)["new_findings"] == []
    assert len(from_plan(plan_loki_pr)) > len(from_plan(plan_asgard))


def test_scenarios_are_well_formed():
    ips = [s.ip for s in ragnarok.SCENARIOS]
    assert len(ips) == len(set(ips)), "each scenario needs its own source IP (it labels the trail)"
    for s in ragnarok.SCENARIOS:
        assert sum(st.objective for st in s.steps) == 1, s.id
        assert all(st.tactic in muninn.TACTIC_ORDER for st in s.steps), s.id


def _report(prevented, detected, fps=0, broken=0, base_prevented=None):
    def side(prev, det):
        return {"summary": {"scenarios": 2, "prevented": sum(prev), "detected": sum(det), "false_positives": fps,
                            "benign_broken": broken},
                "scenarios": [{"id": f"R{i}", "name": "x", "prevented": p, "detected": d} for i, (p, d) in enumerate(zip(prev, det, strict=True))]}
    return {"current": side(prevented, detected), "baseline": side(base_prevented or prevented, detected)}


def test_the_gate_fails_on_regressions_and_precision():
    assert ragnarok.gate(_report([True, True], [True, True]), 2, 2) == []
    assert ragnarok.gate(_report([True, False], [True, True], base_prevented=[True, True]))  # lost a prevention
    assert ragnarok.gate(_report([True, True], [True, True], fps=1))
    assert ragnarok.gate(_report([True, True], [True, True], broken=1))
    assert ragnarok.gate(_report([True, False], [True, True]), min_prevented=2)


def test_bucket_policy_bodies_reach_the_trail():
    from bifrost import ratatoskr
    body = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}).encode()
    auth = {"Authorization": "AWS4-HMAC-SHA256 Credential=AKIAX/20261217/ca-central-1/s3/aws4_request, SignedHeaders=host"}
    req = ratatoskr.describe_request("PUT", f"/{realm.VAULT_BUCKET}?policy", auth, body)
    assert req["eventName"] == "PutBucketPolicy"
    assert req["requestParameters"]["bucketPolicy"]["Statement"][0]["Principal"] == "*"


def test_any_terraform_module_is_pointed_at_the_emulator(tmp_path):
    from bifrost import terraform
    (tmp_path / "main.tf").write_text('terraform {\n  backend "s3" {}\n}\nprovider "aws" {\n  region = "eu-west-1"\n}\n'
                                      'provider "aws" {\n  alias  = "use1"\n  region = "us-east-1"\n}\n', encoding="utf-8")
    out = terraform.emulator_overrides(tmp_path, "http://127.0.0.1:4566").read_text(encoding="utf-8")
    assert out.count('provider "aws"') == 2 and 'alias = "use1"' in out and 'backend "local"' in out
    assert 's3 = "http://127.0.0.1:4566"' in out and "region" not in out   # overrides keep the module's own regions
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "main.tf").write_text('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n', encoding="utf-8")
    plain = terraform.emulator_overrides(bare, "http://127.0.0.1:4566")
    assert plain.name == "bifrost_emulator.tf" and 'region = "us-east-1"' in plain.read_text(encoding="utf-8")

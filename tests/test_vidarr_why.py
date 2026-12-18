"""Víðarr (least privilege, proved), forseti.explain (bifrost why), and OCSF export."""

from __future__ import annotations

import json
from pathlib import Path

from bifrost import forseti, gleipnir, muninn, vidarr
from bifrost.model import Resource

ACCOUNT = "123456789012"
ARN = f"arn:aws:iam::{ACCOUNT}:user/legacy-reporting"
POLICY = json.loads((Path(__file__).parent / "fixtures" / "legacy-reporting.json").read_text(encoding="utf-8"))


def event(name: str, source: str, params: dict, ip: str = "10.20.6.10", error: str | None = None, n: int = 0) -> dict:
    e = {"eventID": f"e-{name}-{n}", "eventTime": f"2026-12-17T10:00:{n:02d}Z", "eventSource": source, "eventName": name,
         "awsRegion": "ca-central-1", "sourceIPAddress": ip, "requestParameters": params,
         "userIdentity": {"type": "IAMUser", "arn": ARN, "accountId": ACCOUNT, "accessKeyId": "AKIA" + "QX7RT2LM4VB6NC3D"}}
    if error:
        e["errorCode"] = error
    return e


def inventory(statements=None) -> list[Resource]:
    return [Resource("iam_user", "legacy-reporting", ARN, {"path": "/", "inline": {"access": statements or POLICY["Statement"]},
                                                           "attached": [], "access_keys": [{"status": "Active"}]})]


LEGIT = [event("GetCallerIdentity", "sts.amazonaws.com", {}, n=1),
         event("ListUserPolicies", "iam.amazonaws.com", {"userName": "legacy-reporting"}, n=2),
         event("ListUserPolicies", "iam.amazonaws.com", {"userName": "legacy-reporting"}, n=3),
         event("PutUserPolicy", "iam.amazonaws.com", {"userName": "odin"}, error="AccessDenied", n=4)]
ATTACK = [event("PutUserPolicy", "iam.amazonaws.com", {"userName": "legacy-reporting"}, ip="203.0.113.10", n=9)]


def test_minimal_policy_is_built_from_allowed_calls_only():
    policy = vidarr.minimal_policy(vidarr.usage(LEGIT, ARN))
    assert policy["Statement"] == [{"Sid": "Used1", "Effect": "Allow", "Action": ["iam:ListUserPolicies"], "Resource": [ARN]}]


def test_rightsize_proves_the_cut_and_measures_the_attack():
    res = vidarr.rightsize(inventory(), "legacy-reporting", LEGIT, ATTACK)
    assert res["legit_broken"] == []                          # every legitimate call still works
    assert set(res["unused"]) == {"iam:PutUserPolicy", "iam:GetUser", "s3:ListAllMyBuckets"}
    assert [b["call"] for b in res["attack_calls_blocked"]] == [f"iam:PutUserPolicy {ARN}"]


def test_an_identity_with_no_use_is_disabled():
    res = vidarr.rightsize(inventory(), "legacy-reporting", [], ATTACK)
    assert res["policy"] is None and res["advice"].startswith("disable")


def test_many_objects_under_a_prefix_become_one_grant():
    reqs = [forseti.Request(ARN, "s3:GetObject", f"arn:aws:s3:::vault/app/c/{i}.json") for i in range(5)]
    assert vidarr.minimal_policy(reqs)["Statement"][0]["Resource"] == ["arn:aws:s3:::vault/app/c/*"]


def test_explain_shows_every_layer_and_agrees_with_evaluate():
    req = forseti.Request(ARN, "iam:PutUserPolicy", ARN, {"aws:SourceIp": "203.0.113.10"})
    scps = [gleipnir.FULL_AWS_ACCESS, *gleipnir.load()]
    out = forseti.explain(req, identity=[("legacy-reporting", POLICY)], scps=scps)
    assert out["decision"]["allowed"] is False
    assert out["decision"]["allowed"] == forseti.evaluate(req, identity=[("legacy-reporting", POLICY)], scps=scps).allowed
    layers = {row["layer"]: row for row in out["layers"]}
    assert [row["layer"] for row in out["layers"]] == ["rcp", "scp", "resource", "boundary", "session", "identity"]
    assert len(layers["scp"]["denies"]) >= 2 and out["decision"]["statement"] == layers["scp"]["denies"][0]
    assert layers["identity"]["allows"] == ["legacy-reporting/ManageReportPolicy"]
    assert not layers["boundary"]["present"]


def test_ocsf_detection_findings():
    alert = {"detection": "MUN-03", "title": "Admin granted", "severity": "critical", "technique": "T1098.003",
             "tactic": "Privilege Escalation", "first_seen": "2026-12-17T10:00:00Z", "last_seen": "2026-12-17T10:00:05Z",
             "identity": "legacy-reporting", "access_keys": ["AKIA..."], "source_ips": ["203.0.113.10"],
             "summary": "legacy-reporting → PutUserPolicy", "event_ids": ["e1", "e2"]}
    [f] = muninn.to_ocsf([alert], "5.0.0")
    assert (f["class_uid"], f["category_uid"], f["type_uid"], f["severity_id"]) == (2004, 2, 200401, 5)
    assert f["finding_info"]["analytic"]["uid"] == "MUN-03" and f["time"] == 1797501600000
    assert f["finding_info"]["attacks"][0]["technique"]["uid"] == "T1098.003"
    assert f["src_endpoint"]["ip"] == "203.0.113.10" and len(f["finding_info"]["related_events"]) == 2

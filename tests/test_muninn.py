"""Muninn's detections on hand-written CloudTrail records (same shape as real CloudTrail)."""

import json
from datetime import datetime, timedelta, timezone

from bifrost import muninn, realm

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
_n = 0


def ev(event, user="hodr", key="AKIAHODR", ip="10.20.5.9", sec=0, ua="aws-cli/2.15", error=None, **params):
    global _n
    _n += 1
    e = {
        "eventTime": realm.iso(T0 + timedelta(seconds=sec)),
        "eventSource": "x.amazonaws.com",
        "eventName": event,
        "sourceIPAddress": ip,
        "userAgent": ua,
        "userIdentity": {"type": "IAMUser", "userName": user, "accessKeyId": key},
        "requestParameters": params or None,
        "eventID": f"e{_n}",
    }
    if error:
        e["errorCode"] = error
    return e


ADMIN = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
LOKI = "203.0.113.66"


def attack_trail():
    return [
        ev("ListBuckets", sec=0),                                      # normal day, from the VPN
        ev("GetCallerIdentity", ip=LOKI, sec=100),                    # MUN-01
        *[ev(n, ip=LOKI, sec=101 + i, error="AccessDenied") for i, n in enumerate(["DescribeInstances", "ListKeys", "DescribeTrails"])],
        ev("PutUserPolicy", ip=LOKI, sec=110, userName="hodr", policyName="mistletoe", policyDocument=ADMIN),
        ev("StopLogging", ip=LOKI, sec=111, name="asgard-trail"),
        ev("CreateUser", ip=LOKI, sec=112, userName="svc-backup-sync"),
        *[ev("GetObject", user="svc-backup-sync", key="AKIABACKDOOR", ip=LOKI, sec=120 + i,
             bucketName=realm.VAULT_BUCKET, key_=f"k{i}") for i in range(6)],
        *[ev("PutObject", user="svc-backup-sync", key="AKIABACKDOOR", ip=LOKI, sec=130 + i,
             bucketName=realm.VAULT_BUCKET) for i in range(6)],
        ev("ScheduleKeyDeletion", user="svc-backup-sync", key="AKIABACKDOOR", ip=LOKI, sec=140, keyId="k-1"),
    ]


def test_the_whole_kill_chain_is_detected():
    result = muninn.watch(attack_trail())
    found = {a["detection"] for a in result["alerts"]}
    # MUN-14: the backdoor user's brand-new key makes its very first call from the internet
    assert found == {"MUN-01", "MUN-02", "MUN-03", "MUN-04", "MUN-05", "MUN-06", "MUN-07", "MUN-08", "MUN-14"}


def test_two_identities_one_attacker_one_incident():
    incidents = muninn.watch(attack_trail())["incidents"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["severity"] == "critical"
    assert set(inc["identities"]) == {"hodr", "svc-backup-sync"}
    assert inc["tactics"][0] == "Initial Access" and inc["tactics"][-1] == "Impact"


def test_normal_operations_raise_no_alerts():
    """False-positive check: the pipeline, the app and engineers on the VPN are quiet."""
    tf = "APN/1.0 HashiCorp/1.0 Terraform/1.17.1 terraform-provider-aws/5.100.0"
    benign = [
        ev("CreateUser", user="odin", key="AKIAODIN", ip="10.20.0.10", ua=tf, userName="freyr-app"),
        ev("CreateAccessKey", user="odin", key="AKIAODIN", ip="10.20.0.10", ua=tf, userName="freyr-app"),
        ev("PutUserPolicy", user="odin", key="AKIAODIN", ip="10.20.0.10", ua=tf, policyDocument=ADMIN),
        *[ev("PutObject", user="freyr-app", key="AKIAAPP", ip="10.20.1.15", sec=i, bucketName=realm.VAULT_BUCKET) for i in range(20)],
        *[ev("GetObject", user="freyr-app", key="AKIAAPP", ip="10.20.1.15", sec=i, bucketName=realm.VAULT_BUCKET) for i in range(20)],
        ev("DescribeInstances", error="AccessDenied"),  # one denied call is not a burst
    ]
    assert muninn.watch(benign)["alerts"] == []


def test_terraform_from_the_internet_is_not_allow_listed():
    """The pipeline allow-list needs BOTH the Terraform user agent and an internal IP."""
    tf = "APN/1.0 HashiCorp/1.0 Terraform/1.17.1"
    sneaky = [ev("StopLogging", ip=LOKI, ua=tf, name="asgard-trail")]
    assert "MUN-04" in [a["detection"] for a in muninn.watch(sneaky)["alerts"]]


def test_slow_reads_are_not_a_burst():
    slow = [ev("GetObject", ip=LOKI, sec=i * 900, bucketName=realm.VAULT_BUCKET) for i in range(6)]
    assert "MUN-06" not in {a["detection"] for a in muninn.watch(slow)["alerts"]}


def test_documentation_ip_ranges_count_as_external():
    assert not realm.is_internal("203.0.113.66")   # ipaddress.is_private would say True
    assert realm.is_internal("10.20.5.9") and realm.is_internal("127.0.0.1")
    assert not realm.is_internal("cloudtrail.amazonaws.com")


def test_loads_real_cloudtrail_file_formats(tmp_path):
    import gzip

    records = attack_trail()
    (tmp_path / "a.json").write_text(json.dumps({"Records": records[:5]}), encoding="utf-8")
    (tmp_path / "b.json.gz").write_bytes(gzip.compress(json.dumps({"Records": records[5:10]}).encode()))
    (tmp_path / "c.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records[10:]), encoding="utf-8")
    loaded = muninn.load([tmp_path / "a.json", tmp_path / "b.json.gz", tmp_path / "c.jsonl"])
    assert len(loaded) == len(records)


def test_realtime_detections_are_deployed_as_eventbridge_rules():
    from pathlib import Path

    tf = (Path(__file__).parents[1] / "terraform" / "asgard" / "detection.tf").read_text(encoding="utf-8")
    for d in muninn.DETECTIONS:
        assert (f'"{d.id.lower()}-' in tf) == d.realtime, d.id

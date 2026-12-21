"""Valkyrie: Muninn on what AWS really logs, and on trails that aren't Asgard's."""

import gzip
import json
from pathlib import Path

import pytest

from bifrost import cli, muninn, realm, valkyrie
from test_muninn import ADMIN, LOKI, ev

DATA = Path(valkyrie.__file__).parent / "data"
OUTSIDE = "444455556666"


def fired(*events, where=None):
    return {a["detection"] for a in muninn.watch(list(events), where)["alerts"]} - {"MUN-01", "MUN-14"}


# -- the benchmark ---------------------------------------------------------

def test_every_recording_is_recognized_and_every_twin_is_quiet():
    s = valkyrie.run()["summary"]
    assert (s["recordings"], s["recognized"], s["false_positives"]) == (36, 36, 0)
    assert s["twins"] >= 69


def test_every_recording_has_a_twin():
    assert all(r["twins"] for r in valkyrie.run()["techniques"] if r["status"] != "no recording")


def test_the_benchmark_can_fail():
    s = valkyrie.run([d for d in muninn.DETECTIONS if d.id != "MUN-24"])["summary"]
    assert s["recognized"] == 32
    loud = muninn.Detection("MUN-99", "Everything", "low", "T0000", "Impact", "", check=lambda events: [[e] for e in events])
    s = valkyrie.run([loud])["summary"]
    assert s["recognized"] == 0  # it also fires on the harmless control, so it earns nothing
    careless = muninn.Detection("MUN-98", "Any sharing", "low", "T1537", "Exfiltration", "", check=lambda events: [
        [e] for e in events if e["eventName"] in ("ModifySnapshotAttribute", "ModifyImageAttribute")])
    s = valkyrie.run([careless])["summary"]
    assert s["recognized"] == 2 and s["false_positives"] >= 2  # right about the attack, wrong about its twins


def test_published_baselines_are_the_first_scores():
    base = json.loads((DATA / "valkyrie-baseline-v6.json").read_text(encoding="utf-8"))
    unseen = json.loads((DATA / "valkyrie-unseen.json").read_text(encoding="utf-8"))
    assert base["summary"]["recognized"] == 8
    assert (unseen["v6"]["recognized"], unseen["first_look"]["recognized"], unseen["first_look"]["recordings"]) == (13, 20, 54)


def test_recordings_are_scrubbed():
    text = (DATA / "stratus-aws.json").read_text(encoding="utf-8")
    assert "AKIA" not in text and "ASIA" not in text and "BEGIN CERT" not in text
    assert "@" not in text.replace("operator@example.com", "")


# -- the shapes real CloudTrail uses ---------------------------------------

def test_ec2_denials_count_as_denials():
    assert "MUN-02" in fired(*[ev("DescribeInstances", sec=i, error="Client.UnauthorizedOperation") for i in range(3)])


@pytest.mark.parametrize(("cidr", "alert"), [("0.0.0.0/0", True), ("208.236.235.254/0", True), ("::/0", True), ("203.0.113.0/24", False)])
def test_the_short_security_group_shape(cidr, alert):
    assert ("MUN-09" in fired(ev("AuthorizeSecurityGroupIngress", groupId="sg-1", cidrIp=cidr, fromPort=22, toPort=22, ipProtocol="tcp"))) == alert


def test_any_spelling_of_a_public_acl():
    everyone = {"x-amz-grant-read": "uri=http://acs.amazonaws.com/groups/global/AllUsers"}
    assert "MUN-11" in fired(ev("PutBucketAcl", bucketName="b", accessControlList=everyone))
    assert "MUN-11" in fired(ev("PutBucketAcl", bucketName="b", **{"x-amz-acl": ["public-read"]}))
    assert not fired(ev("PutBucketAcl", bucketName="b", **{"x-amz-acl": ["private"]}))


# -- each new detection beside its innocent neighbour ------------------------

LOGIN = {"eventSource": "signin.amazonaws.com", "responseElements": {"ConsoleLogin": "Failure"}}
CASES = {
    "MUN-19": (ev("DeleteFlowLogs"), ev("DeleteFlowLogs", ua="Terraform/1.17")),
    "MUN-23": (ev("ModifyInstanceAttribute", instanceId="i-1", attribute="userData", value="<sensitiveDataRemoved>"),
               ev("ModifyInstanceAttribute", instanceId="i-1", attribute="instanceType", value="t3.small")),
    "MUN-27": (ev("AddPermission20150331v2", functionName="f", principal="*") | {"eventSource": "lambda.amazonaws.com"},
               ev("AddPermission20150331v2", functionName="f", principal="s3.amazonaws.com") | {"eventSource": "lambda.amazonaws.com"}),
    "MUN-30": (ev("ModifyDBInstance", dBInstanceIdentifier="db", masterUserPassword="****"),
               ev("ModifyDBInstance", dBInstanceIdentifier="db", allocatedStorage=100)),
    "MUN-31": (ev("CreatePolicyVersion", policyArn="arn:aws:iam::1:policy/p", policyDocument=ADMIN),
               ev("CreatePolicyVersion", policyArn="arn:aws:iam::1:policy/p", policyDocument=json.dumps(
                   {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))),
    "MUN-32": (ev("DeactivateMFADevice", userName="hodr"), ev("EnableMFADevice", userName="hodr")),
    "MUN-34": (ev("PutBucketVersioning", bucketName="b", VersioningConfiguration={"Status": "Suspended"}),
               ev("PutBucketVersioning", bucketName="b", VersioningConfiguration={"Status": "Enabled"})),
}


@pytest.mark.parametrize("detection", CASES)
def test_attack_alerts_and_its_neighbour_does_not(detection):
    attack, innocent = CASES[detection]
    assert detection in fired(attack)
    assert not fired(innocent)


def test_password_guessing_is_a_burst_from_one_address():
    assert "MUN-33" in fired(*[ev("ConsoleLogin", user=f"u{i}", key=None, ip=LOKI, sec=i) | LOGIN for i in range(5)])
    assert not fired(*[ev("ConsoleLogin", key=None, ip=LOKI, sec=i) | LOGIN for i in range(3)])
    assert not fired(*[ev("ConsoleLogin", key=None, ip=LOKI, sec=900 * i) | LOGIN for i in range(8)])


def test_expiring_a_whole_bucket_is_not_housekeeping():
    def rule(days, **scope):
        return ev("PutBucketLifecycle", bucketName="b", LifecycleConfiguration={
            "Rule": {"Status": "Enabled", "Expiration": {"Days": days}, **scope}})
    assert "MUN-34" in fired(rule(1, Filter=""))
    assert not fired(rule(1, Filter={"Prefix": "tmp/"})) and not fired(rule(365, Filter=""))


# -- anyone's trail ----------------------------------------------------------

def test_your_own_accounts_and_networks_are_not_outside():
    share = ev("ModifySnapshotAttribute", snapshotId="snap-1",
               createVolumePermission={"add": {"items": [{"userId": OUTSIDE}]}})
    assert "MUN-24" in fired(share)
    assert not fired(share, where=muninn.Site(accounts={OUTSIDE}))
    first_use = ev("ListBuckets", ip=LOKI)
    inside = ev("ListBuckets", key="AKIAOTHER")
    assert "MUN-14" in {a["detection"] for a in muninn.watch([inside, first_use])["alerts"]}
    office = muninn.Site(networks=[*realm.INTERNAL_NETWORKS, cli.ipaddress.ip_network("203.0.113.0/24")])
    assert not muninn.watch([inside, first_use], office)["alerts"]
    assert muninn.site() is muninn.ASGARD  # the setting doesn't outlive the call


def test_a_named_pipeline_replaces_the_user_agent_rule():
    deploy = {"userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/deploy/run-7", "accessKeyId": "k",
                               "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::1:role/deploy"}}}}
    where = muninn.Site(pipeline=["arn:aws:iam::*:role/deploy"])
    assert "MUN-05" in fired(ev("CreateUser", ip=LOKI) | deploy)
    assert not fired(ev("CreateUser", ip=LOKI) | deploy, where=where)
    assert "MUN-05" in fired(ev("CreateUser", ua="Terraform/1.17"), where=where)  # anyone can send that user agent


def test_a_trail_with_no_inside_traffic_says_so_instead_of_crying_wolf():
    result = muninn.watch([ev("ListBuckets", ip=LOKI)])
    assert not result["alerts"] and "--network" in result["notes"][0]


def test_an_aws_service_name_does_not_tie_two_incidents_together():
    svc = [ev("DeleteFlowLogs", user=u, key=u, ip="cloudformation.amazonaws.com") for u in ("a", "b")]
    assert len(muninn.watch(svc)["incidents"]) == 2


def test_a_whole_bucket_folder_loads_once(tmp_path):
    day = tmp_path / "AWSLogs" / "1" / "CloudTrail" / "eu-west-1" / "2026"
    day.mkdir(parents=True)
    body = gzip.compress(json.dumps({"Records": [ev("ListBuckets"), ev("StopLogging")]}).encode())
    (day / "a.json.gz").write_bytes(body)
    (day / "again.json.gz").write_bytes(body)
    digest = tmp_path / "AWSLogs" / "1" / "CloudTrail-Digest"
    digest.mkdir()
    (digest / "d.json.gz").write_bytes(gzip.compress(b'{"digestS3Bucket": "x"}'))
    assert len(muninn.load([tmp_path])) == 2


def test_the_command_takes_your_environment(tmp_path, capsys):
    trail = tmp_path / "t.json"
    trail.write_text(json.dumps({"Records": [ev("ListBuckets", ip=LOKI)]}), encoding="utf-8")
    assert cli.main(["muninn", str(trail)]) == 0
    assert "skipped" in capsys.readouterr().out
    assert cli.main(["muninn", str(trail), "--network", "203.0.113.0/24"]) == 0
    assert "skipped" not in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["muninn", str(tmp_path / "nope")])


def test_ocsf_names_the_account_the_event_came_from():
    alert = muninn.watch([ev("StopLogging") | {"recipientAccountId": OUTSIDE, "awsRegion": "eu-west-3"}])["alerts"]
    cloud = muninn.to_ocsf(alert)[0]["cloud"]
    assert cloud["account"]["uid"] == OUTSIDE and cloud["region"] == "eu-west-3"


# -- the deployed rules match the same shapes --------------------------------

@pytest.mark.parametrize(("params", "match"), [
    ({"cidrIp": "0.0.0.0/0"}, True),
    ({"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}, True),
    ({"ipPermissions": {"items": [{"ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}}, True),
    ({"cidrIp": "10.0.0.0/8"}, False),
])
def test_the_eventbridge_filter_matches_every_open_shape(params, match):
    from moto.events.models import EventPattern

    leaf = [{"suffix": "/0"}]
    pattern = {"detail": {"$or": [
        {"requestParameters": {"ipPermissions": {"items": {"ipRanges": {"items": {"cidrIp": leaf}}}}}},
        {"requestParameters": {"ipPermissions": {"items": {"ipv6Ranges": {"items": {"cidrIpv6": leaf}}}}}},
        {"requestParameters": {"cidrIp": leaf}}]}}
    # moto doesn't look inside arrays of objects the way EventBridge does, so hand it one element
    flat = json.loads(json.dumps(params).replace("[", "").replace("]", ""))
    assert EventPattern.load(json.dumps(pattern)).matches_event({"detail": {"requestParameters": flat}}) == match
    tf = (Path(__file__).parents[1] / "terraform" / "asgard" / "detection.tf").read_text(encoding="utf-8")
    assert tf.count('[{ suffix = "/0" }]') == 3

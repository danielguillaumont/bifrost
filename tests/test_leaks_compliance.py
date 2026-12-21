"""Secret scanning, the firewall detection + its auto-fix, and compliance as code."""

from bifrost import compliance, gleipnir, leaks, muninn, thor, tyr

FAKE_KEY = "AKIA" + "QX7Z2RTWLM3PB4NH"                      # built at runtime so this file holds no key
FAKE_SECRET = "Xk9" + "fQ2mV7rLp4Zt8Wn1bHc6Yd0Jg5Ks3Ra2Ue/T+"  # 40 characters


def test_finds_aws_keys_and_redacts_them():
    text = f"[default]\naws_access_key_id = {FAKE_KEY}\naws_secret_access_key = {FAKE_SECRET}\n"
    found = leaks.scan_text(text, ".aws/credentials")
    assert [(x.rule, x.line) for x in found] == [("LEAK-AWS-01", 2), ("LEAK-AWS-02", 3)]
    assert FAKE_KEY not in str([x.to_dict() for x in found])          # never echo the secret
    assert leaks.secrets_in(text) == [FAKE_KEY, FAKE_SECRET]


def test_no_false_positives_on_docs_examples_low_entropy_or_allowed_lines():
    text = "\n".join([
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",                      # AWS's documentation key
        "password = changeme-changeme-changeme",                         # long but low entropy
        "url = https://x/?Password=hunter2&Version=2010-05-08",          # query strings stop at '&'
        f"api_key = {FAKE_SECRET}  # bifrost:allow-secret",              # reviewed and allowed
    ])
    assert leaks.scan_text(text) == []
    assert leaks.entropy("aaaaaaaa") == 0 and leaks.entropy(FAKE_SECRET) > 4.5


def test_detects_and_reverts_a_security_group_opened_to_the_internet():
    params = {"groupId": "sg-1", "ipPermissions.1.IpProtocol": "tcp", "ipPermissions.1.FromPort": "22",
              "ipPermissions.1.ToPort": "22", "ipPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0"}
    web = {"groupId": "sg-2", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443, "toPort": 443,
                                                           "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    base = {"eventTime": "2026-12-17T10:00:00.000Z", "eventName": "AuthorizeSecurityGroupIngress", "sourceIPAddress": "10.20.5.23",
            "userAgent": "console", "userIdentity": {"type": "IAMUser", "userName": "oncall"}}
    events = [{**base, "eventID": "a", "requestParameters": params}, {**base, "eventID": "b", "requestParameters": web}]
    alerts = [a.to_dict() for a in muninn.detect(events) if a.detection == "MUN-09"]
    assert [a["event_ids"] for a in alerts] == [["a"]]          # HTTPS to the world is a web front door, not an alert

    calls = []

    class FakeEc2:
        def revoke_security_group_ingress(self, **kw):
            calls.append(kw)

    done = thor.remediate(lambda svc: FakeEc2(), alerts[0], events)
    assert calls == [{"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}]}]
    assert done[0]["action"] == "Revoked internet-open ingress"


def test_every_control_points_at_real_evidence():
    laws, detections = {lw.id for lw in tyr.LAWS}, {d.id for d in muninn.DETECTIONS}
    guardrails = {name for name, _ in gleipnir.load()}
    for ref in compliance.references():
        kind, _, name = ref.partition(":")
        assert {"law": name in laws, "detection": name in detections, "guardrail": name in guardrails,
                "check": True}[kind], ref


def test_assessment_and_tamper_evident_evidence_pack(tmp_path):
    posture = {"findings": [{"law": "TYR-NET-01"}]}
    checks = {c: True for c in ("gate", "no-drift", "no-attack-paths", "no-secrets", "containment", "restore",
                                "auto-remediation", "inventory")}
    result = compliance.assess(posture, checks)
    status = {(c["framework"], c["id"]): c["status"] for c in result["controls"]}
    assert status[(compliance.CIS, "5.2")] == "fail" and status[(compliance.CIS, "3.1")] == "pass"
    assert status[(compliance.CIS, "1.5")] == "manual"
    assert status[(compliance.CIS, "4.5")] == "fail"   # its guardrail evidence wasn't proven by a replay

    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    (tmp_path / "b.md").write_text("# report", encoding="utf-8")
    compliance.evidence_pack(tmp_path)
    assert compliance.verify_pack(tmp_path) == []
    (tmp_path / "b.md").write_text("# report, edited later", encoding="utf-8")
    assert compliance.verify_pack(tmp_path) == ["b.md: changed since the pack was made"]


def test_a_secrets_arn_is_an_address_not_a_secret():
    for partition in ("aws", "aws-cn", "aws-us-gov"):
        arn = ":".join(["arn", partition, "secretsmanager", "us-east-1", "111122223333", "secret", FAKE_SECRET])
        assert not leaks.scan_text(f'{{"secretId": "{arn}"}}')
    assert leaks.scan_text(f"app_secret={FAKE_SECRET}")

"""Tyr's laws and Heimdall's gate, on real `terraform show -json` plans (no Terraform needed)."""

import copy
import json

from bifrost import heimdall, model, tyr


def laws_hit(report) -> set[tuple[str, str]]:
    return {(f["law"], f["resource"]) for f in report["findings"]}


def test_asgard_plan_is_clean(plan_asgard):
    report = heimdall.scan_plan(plan_asgard)
    assert report["findings"] == []
    assert report["score"] == 100
    assert heimdall.passed(report)


def test_lokis_pr_is_blocked_for_the_right_reasons(plan_loki_pr):
    report = heimdall.scan_plan(plan_loki_pr)
    assert not heimdall.passed(report)
    hits = laws_hit(report)
    assert ("TYR-IAM-01", "iam_role:partner-ci") in hits          # Action * on *
    assert ("TYR-IAM-03", "iam_role:partner-ci") in hits          # OIDC trust without "sub"
    assert ("TYR-S3-01", "s3_bucket:asgard-partner-share") in hits  # no public access block
    assert ("TYR-S3-02", "s3_bucket:asgard-partner-share") in hits  # Principal "*"
    assert ("TYR-NET-01", "security_group:partner-debug") in hits   # SSH from 0.0.0.0/0
    # Asgard's own resources are in the same plan and stay clean
    assert all("partner" in f["resource"] for f in report["findings"])


def test_findings_point_at_the_file_and_line(plan_loki_pr, tmp_path):
    folder = tmp_path / "loki-pr"
    folder.mkdir()
    (folder / "pr.tf").write_text('\n\nresource "aws_security_group" "partner_debug" {\n}\n', encoding="utf-8")
    report = heimdall.scan_plan(plan_loki_pr, [(folder, "terraform/loki-pr")])
    ssh = next(f for f in report["findings"] if f["law"] == "TYR-NET-01")
    assert (ssh["file"], ssh["line"]) == ("terraform/loki-pr/pr.tf", 3)


def test_sarif_is_valid_for_github_code_scanning(plan_loki_pr):
    sarif = heimdall.to_sarif(heimdall.scan_plan(plan_loki_pr))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    for rule in run["tool"]["driver"]["rules"]:
        float(rule["properties"]["security-severity"])  # GitHub needs a number
    json.dumps(sarif)


def test_fixing_the_pr_opens_the_gate(plan_loki_pr):
    """Remove Loki's resources from the plan and the gate passes again."""
    plan = copy.deepcopy(plan_loki_pr)
    plan["resource_changes"] = [rc for rc in plan["resource_changes"] if "partner" not in rc["address"]]
    assert heimdall.passed(heimdall.scan_plan(plan))


def test_privilege_escalation_detector():
    stmts = model.parse_policy({"Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"}]})
    assert model.allows_on_any_resource(stmts, "iam:PutUserPolicy")
    scoped = model.parse_policy({"Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy",
                                                "Resource": "arn:aws:iam::1:user/service/*"}]})
    assert not model.allows_on_any_resource(scoped, "iam:PutUserPolicy")
    wildcard = model.parse_policy({"Statement": [{"Effect": "Allow", "Action": "iam:Put*", "Resource": "*"}]})
    assert model.allows_on_any_resource(wildcard, "iam:PutUserPolicy")


def test_break_glass_is_a_declared_exception():
    admin = [{"arn": "arn:aws:iam::aws:policy/AdministratorAccess",
              "statements": model.managed_policy_statements("arn:aws:iam::aws:policy/AdministratorAccess")}]
    odin = model.Resource("iam_user", "odin", "x", {"inline": {}, "attached": admin}, {"access-tier": "break-glass"}, "live")
    intern = model.Resource("iam_user", "intern", "y", {"inline": {}, "attached": admin}, {}, "live")
    report = tyr.evaluate([odin, intern], live=True)
    admins = {f["resource"] for f in report["findings"] if f["law"] == "TYR-IAM-01"}
    assert admins == {"iam_user:intern"}


def test_every_law_is_documented():
    for law in tyr.LAWS:
        assert law.why and law.fix and law.severity in tyr.SEVERITY_WEIGHT and law.csf

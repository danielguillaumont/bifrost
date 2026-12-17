"""Heimdall: guardian of the Bifröst bridge. Nothing reaches Asgard unseen.

The shift-left gate. Runs Tyr's laws on a Terraform plan (before anything is
deployed), asks Frigg whether the plan opens an attack path (a chain of
individually harmless permissions that ends at admin or the crown jewels), and:
  - writes SARIF so GitHub shows each finding as an annotation on the PR diff
  - writes a Markdown summary for the GitHub Actions job page
  - fails the pipeline when a finding is at or above the blocking severity
"""

from __future__ import annotations

import re
from pathlib import Path

from . import frigg, tyr
from .model import from_plan

_RESOURCE = re.compile(r'^[ \t]*resource\s+"([^"]+)"\s+"([^"]+)"', re.M)
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def locate(sources: list[tuple[Path, str]]) -> dict[str, tuple[str, int]]:
    """Map terraform addresses to (repo-relative file, line) for PR annotations."""
    where = {}
    for folder, rel in sources:
        for tf in sorted(Path(folder).glob("*.tf")):
            text = tf.read_text(encoding="utf-8")
            for m in _RESOURCE.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                where[f"{m.group(1)}.{m.group(2)}"] = (f"{rel}/{tf.name}", line)
    return where


PATH_RULE = tyr.Law(
    id="FRIGG-01", title="No attack path to admin or the crown jewels", severity="critical", kinds=(),
    control="—", csf="Protect",
    why="Each permission looks fine alone; chained together they let an outsider or a low-privilege identity take over.",
    fix="Remove the permission named in the path (the choke point), pin the trust policy, or add a permissions boundary.")


def scan_plan(plan: dict, sources: list[tuple[Path, str]] | None = None) -> dict:
    resources = from_plan(plan)
    report = tyr.evaluate(resources, live=False)
    paths = frigg.analyze(resources)
    report["attack_paths"] = paths
    by_name = {(r.name): r for r in resources if r.kind in ("iam_user", "iam_role")}
    for p in paths["findings"]:
        r = by_name.get(p["start"])
        report["findings"].append({
            "law": PATH_RULE.id, "title": PATH_RULE.title, "severity": p["severity"], "control": PATH_RULE.control,
            "csf": PATH_RULE.csf, "resource": r.label if r else p["start"], "address": r.address if r else p["start"],
            "message": f"attack path: {p['entry']} → {p['summary']}", "fix": PATH_RULE.fix, "source": "plan",
        })
        report["counts"][p["severity"]] = report["counts"].get(p["severity"], 0) + 1
    where = locate(sources or [])
    for f in report["findings"]:
        base = f["address"].split("[", 1)[0]
        f["file"], f["line"] = where.get(base, (None, None))
    report["blocking"] = [f for f in report["findings"] if f["severity"] in ("critical", "high")]
    return report


def passed(report: dict, fail_on: str = "high") -> bool:
    limit = tyr.SEVERITY_ORDER.index(fail_on)
    return not any(tyr.SEVERITY_ORDER.index(f["severity"]) <= limit for f in report["findings"])


def to_sarif(report: dict) -> dict:
    rules = []
    for lw in [*tyr.LAWS, PATH_RULE]:
        rules.append({
            "id": lw.id,
            "name": lw.title,
            "shortDescription": {"text": lw.title},
            "fullDescription": {"text": lw.why},
            "help": {"text": f"{lw.why}\nFix: {lw.fix}",
                     "markdown": f"**Why:** {lw.why}\n\n**Fix:** {lw.fix}\n\n**AWS Security Hub control:** {lw.control} · **NIST CSF:** {lw.csf}"},
            "defaultConfiguration": {"level": SARIF_LEVEL[lw.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[lw.severity],
                           "tags": ["security", "terraform", "aws", lw.csf.lower()]},
        })
    results = []
    for f in report["findings"]:
        result = {
            "ruleId": f["law"],
            "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['resource']}: {f['message']}. Fix: {f['fix']}"},
            "partialFingerprints": {"bifrost/v1": f"{f['law']}:{f['address']}:{f['message']}"},
        }
        if f.get("file"):
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f["line"]},
            }}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Heimdall",
                "informationUri": "https://github.com/danielguillaumont/bifrost",
                "semanticVersion": "3.0.0",
                "rules": rules,
            }},
            "results": results,
        }],
    }


def to_markdown(report: dict, title: str = "Heimdall · Terraform security gate", fail_on: str = "high") -> str:
    ok = passed(report, fail_on)
    c = report["counts"]
    lines = [
        f"## {'✅' if ok else '⛔'} {title}",
        "",
        f"**{'PASSED: the bridge is open' if ok else 'BLOCKED: Heimdall closed the bridge'}** · "
        f"posture score **{report['score']}/100** · {report['resources']} resources checked · "
        f"blocking at **{fail_on}** and above",
        "",
        f"| critical | high | medium | low |\n|---|---|---|---|\n| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |",
    ]
    if report["findings"]:
        lines += ["", "| Severity | Law | Resource | Finding | Where |", "|---|---|---|---|---|"]
        for f in report["findings"]:
            where = f"`{f['file']}:{f['line']}`" if f.get("file") else ""
            lines.append(f"| {f['severity']} | {f['law']} ({f['control']}) | `{f['address']}` | {f['message']} | {where} |")
    if report["not_evaluable"]:
        lines += ["", f"_{len(report['not_evaluable'])} check(s) could not be evaluated at plan time (values known only after apply)._"]
    return "\n".join(lines) + "\n"

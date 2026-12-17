"""Forseti's ledger: compliance as code, and a tamper-evident evidence pack.

Auditors (SOC 2, ISO 27001, a bank's third-party review) ask two questions:
which controls do you have, and can you prove they worked on a given day?
Here every control is mapped to the automated checks that evidence it:

  law:TYR-…        a posture rule (Heimdall on the plan, Huginn on the account)
  detection:MUN-…  a threat detection over the audit trail
  guardrail:…      an SCP, proven by Gleipnir's replay (designed, ready to roll out)
  check:…          an end-to-end result of the saga: the gate held, no drift,
                   no attack paths, no leaked secrets, containment verified,
                   every object restored

Frameworks: CIS AWS Foundations Benchmark v3.0.0 (requirement numbers as AWS
Security Hub maps them) and NIST SP 800-53 Rev. 5. Controls that can't be
checked from inside one emulated account (root MFA, for example) are listed
as "manual" instead of being quietly left out.

The evidence pack hashes every report of the run into manifest.json, then
hashes the manifest: change one byte of any report and the pack no longer
verifies (`bifrost verify-evidence`).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from . import muninn, realm, tyr


@dataclass
class Control:
    framework: str
    id: str
    title: str
    evidence: tuple = ()      # () = manual


CIS = "CIS AWS Foundations v3.0.0"
NIST = "NIST SP 800-53 Rev. 5"

CONTROLS = [
    # ---- CIS AWS Foundations Benchmark v3.0.0 ---------------------------------
    Control(CIS, "1.4", "No access key exists for the root user"),
    Control(CIS, "1.5", "MFA is enabled for the root user"),
    Control(CIS, "1.14", "Access keys are rotated every 90 days or less", ("law:TYR-IAM-04",)),
    Control(CIS, "1.16", "No IAM policy allows full '*:*' administrative privileges", ("law:TYR-IAM-01", "check:no-attack-paths")),
    Control(CIS, "1.18", "Instances use IAM roles, not stored keys, to reach AWS", ("law:TYR-IAM-05",)),
    Control(CIS, "2.1.1", "S3 buckets deny HTTP (non-TLS) requests", ("law:TYR-S3-05",)),
    Control(CIS, "2.1.4", "S3 buckets block public access", ("law:TYR-S3-01", "law:TYR-S3-02", "detection:MUN-11",
                                                             "guardrail:07-bucket-exposure-through-pipeline")),
    Control(CIS, "3.1", "CloudTrail is on in all regions", ("law:TYR-LOG-01",)),
    Control(CIS, "3.2", "CloudTrail log file validation is on", ("law:TYR-LOG-02",)),
    Control(CIS, "3.5", "CloudTrail logs are encrypted with KMS", ("law:TYR-LOG-03",)),
    Control(CIS, "3.6", "Customer-managed KMS keys rotate", ("law:TYR-KMS-01",)),
    Control(CIS, "3.7", "VPC flow logging is on in every VPC", ("law:TYR-NET-03",)),
    Control(CIS, "4.4", "IAM policy changes are monitored", ("detection:MUN-03",)),
    Control(CIS, "4.5", "CloudTrail configuration changes are monitored", ("detection:MUN-04", "guardrail:02-protect-audit-trail")),
    Control(CIS, "4.7", "Disabling or deleting customer-managed keys is monitored", ("detection:MUN-08", "guardrail:03-protect-encryption-keys")),
    Control(CIS, "4.10", "Security group changes are monitored", ("detection:MUN-09",)),
    Control(CIS, "5.2", "No security group allows 0.0.0.0/0 to admin ports", ("law:TYR-NET-01",)),
    Control(CIS, "5.3", "No security group allows ::/0 to admin ports", ("law:TYR-NET-01",)),
    Control(CIS, "5.4", "The default security group allows no traffic", ("law:TYR-NET-02",)),
    # ---- NIST SP 800-53 Rev. 5 ----------------------------------------------
    Control(NIST, "AC-2", "Account management", ("law:TYR-IAM-04", "check:no-drift")),
    Control(NIST, "AC-6", "Least privilege", ("law:TYR-IAM-01", "law:TYR-IAM-02", "check:no-attack-paths", "detection:MUN-12")),
    Control(NIST, "AU-2", "Event logging", ("law:TYR-LOG-01",)),
    Control(NIST, "AU-6", "Audit record review, analysis and reporting", ("detection:MUN-01", "detection:MUN-03",
                                                                          "detection:MUN-06", "detection:MUN-07",
                                                                          "detection:MUN-10", "detection:MUN-14",
                                                                          "detection:MUN-15")),
    Control(NIST, "AU-9", "Protection of audit information", ("law:TYR-LOG-02", "law:TYR-LOG-03",
                                                              "guardrail:02-protect-audit-trail")),
    Control(NIST, "CM-2", "Baseline configuration", ("check:gate", "check:no-drift")),
    Control(NIST, "CM-3", "Configuration change control", ("check:gate", "detection:MUN-09", "check:auto-remediation")),
    Control(NIST, "CM-8", "System component inventory", ("check:inventory",)),
    Control(NIST, "CP-9", "System backup", ("law:TYR-S3-04",)),
    Control(NIST, "CP-10", "System recovery and reconstitution", ("check:restore",)),
    Control(NIST, "IA-5", "Authenticator management", ("law:TYR-IAM-04", "law:TYR-IAM-05")),
    Control(NIST, "IA-5(7)", "No embedded unencrypted static authenticators", ("check:no-secrets",)),
    Control(NIST, "IR-4", "Incident handling", ("check:containment",)),
    Control(NIST, "SC-7", "Boundary protection", ("law:TYR-NET-01", "law:TYR-NET-02", "law:TYR-S3-01",
                                                  "guardrail:01-network-perimeter", "guardrail:06-instance-credentials-stay-in-vpc")),
    Control(NIST, "SC-8", "Transmission confidentiality and integrity", ("law:TYR-S3-05",)),
    Control(NIST, "SC-12", "Cryptographic key establishment and management", ("law:TYR-KMS-01", "law:TYR-KMS-02",
                                                                              "guardrail:03-protect-encryption-keys")),
    Control(NIST, "SC-28", "Protection of information at rest", ("law:TYR-S3-03",)),
    Control(NIST, "SI-4", "System monitoring", ("detection:MUN-04", "detection:MUN-08", "detection:MUN-13", "law:TYR-NET-03")),
]


def references() -> set[str]:
    return {e for c in CONTROLS for e in c.evidence}


def assess(posture: dict, checks: dict[str, bool], guardrails: dict | None = None) -> dict:
    """posture: a Tyr report (Huginn on the live account). checks: saga results by name.
    guardrails: Gleipnir's replay (a guardrail counts once it is proven safe to roll out)."""
    failing_laws = {f["law"] for f in posture["findings"]}
    known_laws = {lw.id for lw in tyr.LAWS}
    detections = {d.id for d in muninn.DETECTIONS}
    proven = {g["name"] for g in (guardrails or {}).get("guardrails", []) if g["legit_calls_broken"] == 0}

    def result(ref: str) -> tuple[str, str]:
        kind, _, name = ref.partition(":")
        if kind == "law":
            if name not in known_laws:
                return "fail", f"{name}: no such law"
            return ("fail", f"{name} has findings") if name in failing_laws else ("pass", f"{name}: no findings")
        if kind == "detection":
            return ("pass", f"{name} deployed") if name in detections else ("fail", f"{name} missing")
        if kind == "guardrail":
            return ("pass", f"SCP {name} proven by replay") if name in proven else ("fail", f"SCP {name} not proven")
        if name not in checks:
            return "fail", f"{name}: not run"
        return ("pass", f"{name}: ok") if checks[name] else ("fail", f"{name}: failed")

    rows = []
    for c in CONTROLS:
        evidence = [{"ref": ref, **dict(zip(("status", "note"), result(ref), strict=True))} for ref in c.evidence]
        status = "manual" if not evidence else "fail" if any(e["status"] == "fail" for e in evidence) else "pass"
        rows.append({"framework": c.framework, "id": c.id, "title": c.title, "status": status, "evidence": evidence})

    summary = {}
    for fw in (CIS, NIST):
        mine = [r for r in rows if r["framework"] == fw]
        auto = [r for r in mine if r["status"] != "manual"]
        passed = sum(r["status"] == "pass" for r in auto)
        summary[fw] = {"controls": len(mine), "automated": len(auto), "passed": passed,
                       "failed": len(auto) - passed, "manual": len(mine) - len(auto),
                       "percent": round(100 * passed / len(auto)) if auto else 0}
    return {"controls": rows, "summary": summary}


def to_markdown(before: dict, after: dict) -> str:
    lines = ["# Compliance: before and after the incident", "",
             "Every control is evidenced by automated checks from the saga run. "
             "`manual` = can't be checked from inside one account (for example root MFA).", ""]
    for fw, s in after["summary"].items():
        b = before["summary"][fw]
        lines.append(f"- **{fw}**: {b['passed']}/{b['automated']} automated controls passing before → "
                     f"**{s['passed']}/{s['automated']} after** ({s['manual']} manual)")
    by_id = {(r["framework"], r["id"]): r for r in before["controls"]}
    for fw in after["summary"]:
        lines += ["", f"## {fw}", "", "| Control | Title | Before | After | Evidence |", "|---|---|---|---|---|"]
        for r in [x for x in after["controls"] if x["framework"] == fw]:
            ev = "; ".join(e["note"] for e in r["evidence"]) or "manual check"
            lines.append(f"| {r['id']} | {r['title']} | {by_id[(fw, r['id'])]['status']} | **{r['status']}** | {ev} |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Evidence pack
# --------------------------------------------------------------------------

MANIFEST = "manifest.json"
VIEWS = ("index.html", "dashboard.html", "ragnarok.html")


def evidence_pack(reports: Path, extra: list[Path] = ()) -> dict:
    """Hash every report (and extra files, e.g. the raw audit trail) into a manifest."""
    entries = []
    for p in sorted(reports.glob("*")) + list(extra):
        # the HTML views are re-renderable from the hashed JSON, so they aren't evidence themselves
        if p.is_file() and p.name not in (MANIFEST, *VIEWS):
            entries.append({"file": p.name, "bytes": p.stat().st_size, "sha256": realm.sha256_file(p)})
    body = "\n".join(f"{e['sha256']}  {e['file']}" for e in entries)
    manifest = {
        "generated": realm.iso(),
        "commit": os.environ.get("GITHUB_SHA", "local"),
        "files": entries,
        "pack_sha256": realm.sha256_bytes(body.encode()),
    }
    realm.write_json(reports / MANIFEST, manifest)
    return manifest


def verify_pack(reports: Path, extra_dirs: list[Path] = ()) -> list[str]:
    """Re-hash every file in the manifest. Returns the problems (empty = intact)."""
    manifest = realm.read_json(reports / MANIFEST)
    problems = []
    for e in manifest["files"]:
        p = next((d / e["file"] for d in [reports, *extra_dirs] if (d / e["file"]).exists()), None)
        if p is None:
            problems.append(f"{e['file']}: missing")
        elif realm.sha256_file(p) != e["sha256"]:
            problems.append(f"{e['file']}: changed since the pack was made")
    body = "\n".join(f"{e['sha256']}  {e['file']}" for e in manifest["files"])
    if realm.sha256_bytes(body.encode()) != manifest["pack_sha256"]:
        problems.append("manifest: pack hash does not match its file list")
    return problems

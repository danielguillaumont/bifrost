"""Heimdall: the watchman of Bifröst. He sees and hears everything in the nine realms.

Audits an Azure estate (resources and role assignments) against security and compliance
rules, maps each finding to a Microsoft cloud security benchmark (MCSB) control, and writes
the az CLI command that would fix it. It never changes anything itself.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Callable, Iterator

from .common import DEFAULT_ESTATE, Realms, banner, c, iso, sev, write_report

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
MGMT_PORTS = {"22": "SSH", "3389": "RDP"}
PACS_PORTS = {"104": "DICOM", "11112": "DICOM", "2575": "HL7 MLLP", "1433": "SQL Server"}
OPEN_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}
PRIVILEGED_ROLES = {"Owner", "Contributor", "User Access Administrator"}
LOGGED_TYPES = {
    "Microsoft.Storage/storageAccounts",
    "Microsoft.KeyVault/vaults",
    "Microsoft.Network/networkSecurityGroups",
    "Microsoft.Compute/virtualMachines",
    "Microsoft.RecoveryServices/vaults",
}

Finding = dict
Rule = Callable[[dict, dict], Iterator[Finding]]
RULES: list[tuple[str, Rule]] = []


def rule(applies_to: str):
    def register(fn: Rule) -> Rule:
        RULES.append((applies_to, fn))
        return fn

    return register


def finding(rule_id, title, severity, res, detail, control, fix) -> Finding:
    return {
        "rule": rule_id,
        "title": title,
        "severity": severity,
        "resource": res.get("name") or res.get("principal"),
        "resourceGroup": res.get("resourceGroup", ""),
        "detail": detail,
        "control": control,
        "fix": fix,
    }


def _rg(res: dict) -> str:
    return res.get("resourceGroup", "<rg>")


# ---- every resource -------------------------------------------------------------------


@rule("*")
def data_residency(res, estate):
    allowed = estate.get("policy", {}).get("allowedLocations", [])
    if allowed and res.get("location") not in allowed:
        yield finding(
            "LOC-01", "Resource outside Canada", "high", res,
            f"Located in {res['location']}; patient data must stay in {', '.join(allowed)}.",
            "Org policy: data residency (Azure Policy 'Allowed locations')",
            f"# Move: redeploy {res['name']} in canadacentral, migrate data, delete the old one.\n"
            f"az policy assignment create --name allowed-locations --policy e56962a6-4747-49cd-b67b-bf8b01975c4c "
            f"--params '{{\"listOfAllowedLocations\":{{\"value\":[\"canadacentral\",\"canadaeast\"]}}}}'",
        )


@rule("*")
def required_tags(res, estate):
    needed = estate.get("policy", {}).get("requiredTags", [])
    missing = [t for t in needed if t not in (res.get("tags") or {})]
    if missing:
        yield finding(
            "TAG-01", "Missing ownership or data-class tags", "low", res,
            f"Missing tags: {', '.join(missing)}. Without them nobody knows who owns it or whether it holds PHI.",
            "MCSB AM-2: use only approved services / asset inventory",
            f"az resource tag --ids $(az resource show -g {_rg(res)} -n {res['name']} --resource-type {res['type']} --query id -o tsv) "
            f"--tags owner=<team> dataClass=<PHI|infra|logs> --is-incremental",
        )


@rule("*")
def diagnostic_logs(res, estate):
    if res["type"] in LOGGED_TYPES and not res.get("properties", {}).get("diagnosticsWorkspace"):
        yield finding(
            "LOG-01", "No diagnostic logs", "medium", res,
            "Logs are not sent to Log Analytics, so an investigation would have nothing to read.",
            "MCSB LT-3: enable logging for security investigation",
            f"az monitor diagnostic-settings create --name to-log-analytics --resource <{res['name']}-id> "
            f"--workspace log-asgard --logs '[{{\"categoryGroup\":\"audit\",\"enabled\":true}}]'",
        )


# ---- storage --------------------------------------------------------------------------


@rule("Microsoft.Storage/storageAccounts")
def storage(res, estate):
    p = res.get("properties", {})
    n, g = res["name"], _rg(res)
    if p.get("allowBlobPublicAccess"):
        yield finding(
            "STG-01", "Blob public access allowed", "critical", res,
            "Anyone with a container URL could read images without signing in.",
            "MCSB NS-2 / DP-2: no anonymous access to data",
            f"az storage account update -n {n} -g {g} --allow-blob-public-access false",
        )
    if p.get("minimumTlsVersion", "TLS1_2") < "TLS1_2":
        yield finding(
            "STG-02", "Old TLS allowed", "high", res,
            f"Minimum TLS is {p['minimumTlsVersion']}; TLS 1.0 and 1.1 are broken.",
            "MCSB DP-3: encrypt sensitive data in transit",
            f"az storage account update -n {n} -g {g} --min-tls-version TLS1_2",
        )
    if not p.get("supportsHttpsTrafficOnly", True):
        yield finding(
            "STG-03", "HTTP allowed", "high", res, "Unencrypted HTTP requests are accepted.",
            "MCSB DP-3: encrypt sensitive data in transit",
            f"az storage account update -n {n} -g {g} --https-only true",
        )
    if not p.get("blobSoftDeleteDays"):
        yield finding(
            "STG-04", "Blob soft delete off", "medium", res,
            "A deleted or overwritten image is gone for good.",
            "MCSB BR-1: ensure regular automated backups",
            f"az storage account blob-service-properties update -n {n} -g {g} "
            f"--enable-delete-retention true --delete-retention-days 14 --enable-versioning true",
        )


# ---- network --------------------------------------------------------------------------


@rule("Microsoft.Network/networkSecurityGroups")
def nsg(res, estate):
    for r in res.get("properties", {}).get("securityRules", []):
        if r.get("direction") != "Inbound" or r.get("access") != "Allow":
            continue
        if str(r.get("sourceAddressPrefix", "")).lower() not in OPEN_SOURCES:
            continue
        port = str(r.get("destinationPortRange"))
        fix = (
            f"az network nsg rule update -g {_rg(res)} --nsg-name {res['name']} -n {r['name']} --access Deny"
            f"\n# then reach servers through Azure Bastion or Just-In-Time VM access"
        )
        if port in MGMT_PORTS or port == "*":
            yield finding(
                "NSG-01", f"{MGMT_PORTS.get(port, 'All ports')} open to the internet", "critical", res,
                f"Rule '{r['name']}' allows {MGMT_PORTS.get(port, 'any port')} from anywhere. "
                f"Exposed RDP is a common way in for attackers on hospital networks.",
                "MCSB NS-1: establish network segmentation boundaries", fix,
            )
        elif port in PACS_PORTS:
            yield finding(
                "NSG-02", f"{PACS_PORTS[port]} open to the internet", "critical", res,
                f"Rule '{r['name']}' exposes {PACS_PORTS[port]} publicly. It should only cross Bifröst (VPN/ExpressRoute).",
                "MCSB NS-1: establish network segmentation boundaries", fix,
            )


# ---- key vault ------------------------------------------------------------------------


@rule("Microsoft.KeyVault/vaults")
def key_vault(res, estate):
    p = res.get("properties", {})
    if not p.get("enablePurgeProtection"):
        yield finding(
            "KV-01", "Key Vault purge protection off", "medium", res,
            "A deleted key or certificate can be purged before anyone notices.",
            "MCSB DP-8: ensure security of key and certificate repository",
            f"az keyvault update -n {res['name']} -g {_rg(res)} --enable-purge-protection true",
        )
    if not p.get("enableRbacAuthorization"):
        yield finding(
            "KV-02", "Key Vault uses access policies, not RBAC", "low", res,
            "Access policies bypass the central role model and PIM.",
            "MCSB PA-7: follow just enough administration",
            f"az keyvault update -n {res['name']} -g {_rg(res)} --enable-rbac-authorization true",
        )


# ---- compute --------------------------------------------------------------------------


@rule("Microsoft.Compute/virtualMachines")
def vm(res, estate):
    p = res.get("properties", {})
    if not p.get("backupProtected"):
        yield finding(
            "BKP-01", "VM not backed up", "high", res,
            "This server is not protected in the Mímir vault (rsv-mimir).",
            "MCSB BR-1: ensure regular automated backups",
            f"az backup protection enable-for-vm --vault-name rsv-mimir -g {_rg(res)} "
            f"--vm {res['name']} --policy-name daily-30d-monthly-12m",
        )
    if not p.get("encryptionAtHost"):
        yield finding(
            "VM-01", "Encryption at host off", "medium", res,
            "Temp disks and caches are not encrypted.",
            "MCSB DP-4: enable data at rest encryption by default",
            f"az vm update -n {res['name']} -g {_rg(res)} --set securityProfile.encryptionAtHost=true",
        )


# ---- identity -------------------------------------------------------------------------


def iam_findings(estate: dict) -> Iterator[Finding]:
    for a in estate.get("roleAssignments", []):
        at_sub = a["scope"].count("/") <= 2
        if a["role"] == "Owner" and a["assignment"] == "Active" and a["principalType"] == "User":
            yield finding(
                "IAM-01", "Standing Owner access", "high", a,
                f"{a['principal']} is Owner of the {'subscription' if at_sub else 'scope'} all the time. "
                f"Make it PIM-eligible so it is requested, approved and time-limited.",
                "MCSB PA-1 / PA-2: limit highly privileged users, avoid standing access",
                f"az role assignment delete --assignee {a['principal']} --role Owner --scope {a['scope']}\n"
                f"# then add an eligible assignment in Entra ID > Privileged Identity Management",
            )
        if a["principalType"] == "Guest" and a["role"] in PRIVILEGED_ROLES:
            yield finding(
                "IAM-02", "Guest account with write access", "high", a,
                f"External guest {a['principal']} holds {a['role']} on production. "
                f"Guests should get time-boxed, least-privilege access with an access review.",
                "MCSB PA-7: follow just enough administration",
                f"az role assignment delete --assignee {a['principal']} --role {a['role']} --scope {a['scope']}",
            )


# ---- run ------------------------------------------------------------------------------


def audit(estate: dict) -> dict:
    findings: list[Finding] = []
    checks = 0
    for res in estate.get("resources", []):
        for applies_to, fn in RULES:
            if applies_to in ("*", res["type"]):
                checks += 1
                findings.extend(fn(res, estate))
    checks += len(estate.get("roleAssignments", []))
    findings.extend(iam_findings(estate))
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))

    counts = Counter(f["severity"] for f in findings)
    score = round(100 * (1 - len({(f["rule"], f["resource"]) for f in findings}) / max(checks, 1)))
    return {
        "generated": iso(),
        "subscription": estate.get("subscription", {}).get("name"),
        "resources": len(estate.get("resources", [])),
        "roleAssignments": len(estate.get("roleAssignments", [])),
        "checks": checks,
        "score": score,
        "counts": {s: counts.get(s, 0) for s in SEVERITY_ORDER},
        "findings": findings,
    }


def load_estate(path: Path | None = None) -> dict:
    return json.loads(Path(path or DEFAULT_ESTATE).read_text(encoding="utf-8"))


def write_fix_script(report: dict, path: Path) -> Path:
    lines = [
        "# Remediation plan written by Heimdall. REVIEW EVERY LINE before running.",
        f"# Subscription: {report['subscription']}   Generated: {report['generated']}",
        "# Raise a change request first: these touch production PACS resources.",
        "",
    ]
    for f in report["findings"]:
        lines += [f"# [{f['severity'].upper()}] {f['rule']} {f['title']} -> {f['resource']}", f["fix"], ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def run(r: Realms, estate_path: Path | None = None, quiet: bool = False) -> dict:
    report = audit(load_estate(estate_path))
    write_report(r, "heimdall", report)
    write_fix_script(report, r.reports / "heimdall-fixes.ps1")
    if quiet:
        return report

    banner("HEIMDALL  watches the bridge", f"Security audit of {report['subscription']}: "
           f"{report['resources']} resources, {report['roleAssignments']} role assignments, {report['checks']} checks")
    for f in report["findings"]:
        print(f"  {sev(f['severity'])} {f['rule']:<7} {f['title']:<40} {c(f['resource'], 'cyan')}")
    k = report["counts"]
    print()
    print(f"  Score {c(str(report['score']) + '/100', 'bold')}   "
          f"critical {k['critical']}  high {k['high']}  medium {k['medium']}  low {k['low']}")
    print(c(f"  Fix plan: {r.reports / 'heimdall-fixes.ps1'}", "grey"))
    return report

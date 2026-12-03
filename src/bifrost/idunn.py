"""Iðunn keeps the golden apples that stop the gods from growing old. Without her, Asgard ages.

Checks every server from the OS up to the application (OS patches, SQL Server, .NET, monitoring
agent, the PACS software itself) against a baseline, then writes a rolling patch plan that
keeps the PACS online: one node at a time, drained from the load balancer, SQL secondary first.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from .common import DEFAULT_BASELINE, Realms, banner, c, iso, sev, write_report
from .heimdall import load_estate


def _v(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split(".") if p.isdigit())


def assess(estate: dict, baseline: dict) -> list[dict]:
    tel = estate.get("telemetry", {})
    as_of = date.fromisoformat(tel.get("asOf", date.today().isoformat()))
    roles = {r["name"]: r.get("tags", {}).get("role", "") for r in estate.get("resources", [])}
    rows = []
    for vm, t in tel.items():
        if not isinstance(t, dict):
            continue
        age = (as_of - date.fromisoformat(t["lastPatched"])).days
        behind = [
            {"app": app, "installed": have, "required": need}
            for app, have in t.get("installed", {}).items()
            if (need := baseline["apps"].get(app)) and _v(have) < _v(need)
        ]
        os_ok = age <= baseline["osPatchMaxAgeDays"]
        status = "ok" if os_ok and not behind else ("high" if not os_ok else "medium")
        rows.append({"vm": vm, "role": roles.get(vm, ""), "os": t["os"], "lastPatched": t["lastPatched"],
                     "patchAgeDays": age, "osCompliant": os_ok, "appsBehind": behind, "status": status})
    return rows


def rolling_plan(rows: list[dict]) -> list[str]:
    """The order matters more than the patches. Never take both halves of a pair down at once."""
    by_role: dict[str, list[str]] = {}
    for row in rows:
        by_role.setdefault(row["role"], []).append(row["vm"])
    steps = ["Raise the change request, tell the hospital's imaging team the window, snapshot each VM in Mímir first."]
    for vm in by_role.get("dicom-router", []):
        steps.append(f"{vm}: patch in the quiet window; scanners queue and retry while it reboots. Verify with C-ECHO.")
    for vm in sorted(by_role.get("pacs-app", [])):
        steps.append(f"{vm}: drain from lb-pacs-internal, patch, reboot, C-ECHO + test study, put back in the pool.")
    for vm in by_role.get("sql-secondary", []):
        steps.append(f"{vm}: patch the AlwaysOn secondary first, wait for SYNCHRONIZED.")
    secondaries, primaries = by_role.get("sql-secondary", []), by_role.get("sql-primary", [])
    if secondaries and primaries:
        steps.append(f"Fail ag-asgard over to {secondaries[0]} (planned manual failover, no data loss).")
        steps.append(f"{primaries[0]}: now the secondary, patch it, wait for SYNCHRONIZED, fail back if needed.")
    steps.append("Ravens flight after the window: every check green before closing the change.")
    return steps


def run(r: Realms, estate_path: Path | None = None, baseline_path: Path | None = None, quiet: bool = False) -> dict:
    baseline = json.loads(Path(baseline_path or DEFAULT_BASELINE).read_text(encoding="utf-8"))
    rows = assess(load_estate(estate_path), baseline)
    report = {
        "generated": iso(),
        "maxPatchAgeDays": baseline["osPatchMaxAgeDays"],
        "servers": rows,
        "compliant": sum(x["status"] == "ok" for x in rows),
        "plan": rolling_plan(rows),
    }
    write_report(r, "idunn", report)
    if not quiet:
        banner("IÐUNN  golden apples", f"OS and application versions vs baseline (OS patches older than "
               f"{baseline['osPatchMaxAgeDays']} days fail)")
        for x in rows:
            apps = ", ".join(f"{a['app']} {a['installed']}->{a['required']}" for a in x["appsBehind"]) or "apps current"
            print(f"  {sev(x['status'])} {x['vm']:<13} OS patched {x['patchAgeDays']:>3} days ago   {c(apps, 'grey')}")
        print(f"\n  {report['compliant']}/{len(rows)} servers compliant. Rolling patch plan:")
        for i, s in enumerate(report["plan"], 1):
            print(f"   {i}. {s}")
    return report

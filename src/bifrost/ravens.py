"""Huginn and Muninn, Odin's ravens: Thought and Memory. Every morning they fly over the
nine realms and come back to tell him what they saw.

  Huginn (thought) checks what is running right now: DICOM echo, HL7 port, database, disk, backups.
  Muninn (memory) reads what Azure Monitor remembers about every server: heartbeats, disks,
  CPU, certificates, the SQL AlwaysOn group, the VPN and the load balancer.
"""

from __future__ import annotations

import shutil
import socket
import sqlite3
from contextlib import closing
from datetime import date, datetime

from . import mimir
from .bridge import reconcile
from .common import DICOM_PORT, MLLP_PORT, Realms, banner, c, iso, now, sev, write_report
from .heimdall import load_estate
from .midgard import echo


def check(raven, target, name, status, detail, kind):
    return {"raven": raven, "target": target, "check": name, "status": status, "detail": detail, "kind": kind}


# ---- Huginn: live ----------------------------------------------------------------------


def huginn(r: Realms, host: str = "127.0.0.1", dicom_port: int = DICOM_PORT, mllp_port: int = MLLP_PORT) -> list[dict]:
    out = []

    e = echo(host, dicom_port)
    out.append(check("Huginn", "bifrost-gateway", "DICOM C-ECHO",
                     "ok" if e["ok"] else "critical",
                     f"ASGARD answered in {e['ms']} ms" if e["ok"] else f"no answer on {host}:{dicom_port}", "echo"))

    try:
        with socket.create_connection((host, mllp_port), timeout=2):
            out.append(check("Huginn", "bifrost-gateway", "HL7 MLLP port", "ok", f"{host}:{mllp_port} accepting", "mllp"))
    except OSError:
        out.append(check("Huginn", "bifrost-gateway", "HL7 MLLP port", "critical", f"{host}:{mllp_port} refused", "mllp"))

    if r.db.exists():
        with closing(sqlite3.connect(r.db)) as con:
            ok = con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        out.append(check("Huginn", "pacs-index", "Database integrity", "ok" if ok else "critical",
                         "integrity_check ok" if ok else "integrity_check FAILED", "db"))
    else:
        out.append(check("Huginn", "pacs-index", "Database integrity", "critical", "database missing", "db"))

    usage = shutil.disk_usage(r.root)
    free = 100 * usage.free / usage.total
    out.append(check("Huginn", "blob-store", "Free space", "ok" if free > 15 else "warning",
                     f"{free:.0f}% free ({usage.free // 2**30} GiB)", "disk"))

    point = mimir.latest(r)
    if point:
        age_h = (now() - datetime.fromisoformat(point["created"])).total_seconds() / 3600
        out.append(check("Huginn", "mimir", "Last backup", "ok" if age_h < 26 else "critical",
                         f"{age_h * 60:.0f} min ago, {point['instances']} images", "backup"))
    else:
        out.append(check("Huginn", "mimir", "Last backup", "critical", "no restore point exists", "backup"))

    wl = reconcile(r)
    out.append(check("Huginn", "worklist", "Orders vs studies", "warning" if wl["orphans"] else "ok",
                     f"{wl['matched']} matched, {wl['orphans']} orphan studies, {wl['scheduled']} awaiting images",
                     "orphans"))
    return out


# ---- Muninn: what Azure Monitor remembers ----------------------------------------------


def muninn(estate: dict) -> list[dict]:
    tel = estate.get("telemetry", {})
    as_of = date.fromisoformat(tel.get("asOf", date.today().isoformat()))
    out = []
    for vm, t in tel.items():
        if not isinstance(t, dict):
            continue
        hb = t.get("heartbeatMinutesAgo", 0)
        out.append(check("Muninn", vm, "Heartbeat", "critical" if hb > 10 else "ok", f"last seen {hb} min ago", "heartbeat"))

        for disk, pct in t.get("disks", {}).items():
            status = "critical" if pct < 10 else "warning" if pct < 15 else "ok"
            if status != "ok" or disk in ("C:", "/"):
                out.append(check("Muninn", vm, f"Disk {disk}", status, f"{pct}% free", "disk"))

        cpu = t.get("cpuPct", 0)
        if cpu > 85:
            out.append(check("Muninn", vm, "CPU", "warning", f"{cpu}% for 15 min", "cpu"))

        for cert in t.get("certs", []):
            days = (date.fromisoformat(cert["expires"]) - as_of).days
            status = "critical" if days < 7 else "warning" if days < 30 else "ok"
            out.append(check("Muninn", vm, f"Certificate {cert['name']}", status, f"expires in {days} days ({cert['expires']})", "cert"))

        ag = t.get("sqlAlwaysOn")
        if ag:
            status = "ok" if ag["syncHealth"] == "HEALTHY" else "critical"
            out.append(check("Muninn", vm, f"AlwaysOn {ag['availabilityGroup']}", status, f"{ag['role']}, {ag['syncHealth']}", "ag"))

    for res in estate.get("resources", []):
        p = res.get("properties", {})
        if res["type"] == "Microsoft.Network/connections":
            up = p.get("connectionStatus") == "Connected"
            out.append(check("Muninn", res["name"], "Bifröst VPN tunnel", "ok" if up else "critical",
                             f"{p.get('connectionStatus')}, {p.get('ingressMB24h', 0) / 1024:.1f} GB in over 24h", "vpn"))
        if res["type"] == "Microsoft.Network/loadBalancers":
            for b in p.get("backendPool", []):
                out.append(check("Muninn", res["name"], f"Probe -> {b['vm']}", "ok" if b["probeHealthy"] else "critical",
                                 f"TCP {p['probe']['port']} {'healthy' if b['probeHealthy'] else 'DOWN'}", "lb"))
    return out


def run(r: Realms, estate_path=None, quiet: bool = False, **live) -> dict:
    checks = huginn(r, **live) + muninn(load_estate(estate_path))
    counts = {s: sum(x["status"] == s for x in checks) for s in ("ok", "warning", "critical")}
    report = {"generated": iso(), "counts": counts, "checks": checks}
    write_report(r, "ravens", report)
    if not quiet:
        banner("HUGINN & MUNINN  the morning flight",
               "Thought checks what runs now. Memory reads what Azure Monitor saw overnight.")
        for x in checks:
            if x["status"] != "ok" or x["raven"] == "Huginn":
                print(f"  {sev(x['status'])} {x['raven']:<7} {x['target']:<18} {x['check']:<26} {c(x['detail'], 'grey')}")
        print(f"\n  {counts['ok']} ok, {counts['warning']} warning, {counts['critical']} critical "
              f"{c('(ok checks from Muninn hidden)', 'grey')}")
    return report

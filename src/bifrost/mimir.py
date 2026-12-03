"""Mímir's well remembers everything. Odin gave an eye to drink from it: memory has a price
(storage, retention). This module backs Asgard up, restores it, proves the restore works,
and runs Ragnarök: the disaster-recovery drill.

The two numbers every backup conversation comes back to:
  RPO (recovery point objective): how much data you can afford to lose. Here: time since the last backup.
  RTO (recovery time objective): how long you can afford to be down. Here: time to restore and verify.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

from .bridge import inventory
from .common import Realms, banner, c, iso, now, sha256_file, write_report

KEEP = 7  # restore points to keep


def backup(r: Realms) -> dict:
    stamp = now().strftime("%Y%m%dT%H%M%S%fZ")
    dest = r.mimir / stamp
    (dest / "blob").mkdir(parents=True)

    # Online copy of the database: sqlite's backup API is consistent even while the gateway writes.
    # (SQL Server equivalent: BACKUP DATABASE ... WITH CHECKSUM, or Azure Backup for SQL in VM.)
    if r.db.exists():
        with closing(sqlite3.connect(r.db)) as src, closing(sqlite3.connect(dest / "pacs.db")) as dst:
            src.backup(dst)
    if r.blob.exists():
        shutil.copytree(r.blob, dest / "blob", dirs_exist_ok=True)

    files = {str(p.relative_to(dest)).replace("\\", "/"): sha256_file(p) for p in sorted(dest.rglob("*")) if p.is_file()}
    inv = inventory(r)
    manifest = {"created": iso(), "files": files, "studies": inv["studies"], "instances": inv["instances"]}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    for old in restore_points(r)[KEEP:]:
        shutil.rmtree(old)
    return {"path": str(dest), "created": manifest["created"], "files": len(files),
            "studies": len(inv["studies"]), "instances": inv["instances"]}


def restore_points(r: Realms) -> list[Path]:
    """Newest first."""
    return sorted((p for p in r.mimir.iterdir() if (p / "manifest.json").exists()), reverse=True) if r.mimir.exists() else []


def latest(r: Realms) -> dict | None:
    points = restore_points(r)
    if not points:
        return None
    m = json.loads((points[0] / "manifest.json").read_text(encoding="utf-8"))
    return {"path": str(points[0]), **m}


def verify(point: Path) -> list[str]:
    """Every file must exist and match its checksum, and the database must pass integrity_check."""
    manifest = json.loads((point / "manifest.json").read_text(encoding="utf-8"))
    problems = [f"checksum mismatch: {rel}" for rel, digest in manifest["files"].items()
                if not (point / rel).exists() or sha256_file(point / rel) != digest]
    if (point / "pacs.db").exists():
        with closing(sqlite3.connect(point / "pacs.db")) as con:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                problems.append("database integrity_check failed")
    return problems


def restore(r: Realms, point: Path) -> dict:
    problems = verify(point)
    if problems:
        raise RuntimeError("Backup is damaged, refusing to restore: " + "; ".join(problems[:3]))
    r.asgard.mkdir(parents=True, exist_ok=True)
    if (point / "pacs.db").exists():
        shutil.copy2(point / "pacs.db", r.db)
    shutil.copytree(point / "blob", r.blob, dirs_exist_ok=True)
    return inventory(r)


def _destroy_asgard(r: Realms) -> None:
    target = r.asgard.resolve()
    if r.root.resolve() not in target.parents:  # never delete anything outside the runtime folder
        raise RuntimeError(f"Refusing to delete {target}: not inside {r.root}")
    shutil.rmtree(target, ignore_errors=True)


def ragnarok(r: Realms, quiet: bool = False) -> dict:
    """The DR drill. Destroy Asgard's data, restore it from Mímir, prove what came back and what did not."""
    point = latest(r)
    if not point:
        raise RuntimeError("Mímir is empty: take a backup before you start Ragnarök.")

    before = inventory(r)
    disaster_at = now()
    rpo_s = (disaster_at - datetime.fromisoformat(point["created"])).total_seconds()

    _destroy_asgard(r)  # Fimbulwinter: the primary is gone
    start = time.perf_counter()
    after = restore(r, Path(point["path"]))
    rto_s = time.perf_counter() - start

    lost = sorted(set(before["studies"]) - set(after["studies"]))
    result = {
        "generated": iso(),
        "restorePoint": point["created"],
        "rpoSeconds": round(rpo_s, 1),
        "rtoSeconds": round(rto_s, 2),
        "studiesBefore": len(before["studies"]),
        "studiesAfter": len(after["studies"]),
        "instancesBefore": before["instances"],
        "instancesAfter": after["instances"],
        "lostAccessions": lost,
        "verified": True,
        "lesson": (
            f"{len(lost)} stud{'y' if len(lost) == 1 else 'ies'} arrived after the last backup and did not survive. "
            "That gap is the RPO. In production, Azure Blob versioning plus zone-redundant storage and "
            "SQL Server AlwaysOn shrink it to seconds; the hospital modality can also resend from its local cache."
            if lost else "Everything came back. RPO was met."
        ),
    }
    write_report(r, "ragnarok", result)
    if not quiet:
        banner("RAGNARÖK  the disaster drill", "Destroy Asgard's data, restore from Mímir's well, count the survivors")
        print(f"  Restore point      {point['created']}")
        print(f"  Asgard destroyed   {before['instances']} images in {len(before['studies'])} studies gone")
        print(f"  Restored + verified in {c(f'{rto_s:.2f}s', 'bold')} (RTO)   checksums OK, integrity_check OK")
        print(f"  Data at risk       {rpo_s:.0f}s since last backup (RPO)")
        if lost:
            print(c(f"  Lost: {', '.join(lost)}", "red"))
        print(c(f"  {result['lesson']}", "grey"))
    return result

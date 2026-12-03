"""Shared paths and console helpers."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ESTATE_DIR = REPO / "estate"
DEFAULT_ESTATE = ESTATE_DIR / "asgard-estate.json"
DEFAULT_BASELINE = ESTATE_DIR / "idunn-baseline.json"

DICOM_PORT = 11112
MLLP_PORT = 2575
AE_TITLE = "ASGARD"


@dataclass(frozen=True)
class Realms:
    """Where each realm keeps its files. Everything lives under one runtime folder."""

    root: Path

    @property
    def midgard(self) -> Path:  # the hospital: studies and orders waiting to be sent
        return self.root / "midgard"

    @property
    def asgard(self) -> Path:  # the cloud PACS: image blobs and the index database
        return self.root / "asgard"

    @property
    def blob(self) -> Path:
        return self.asgard / "blob"

    @property
    def db(self) -> Path:
        return self.asgard / "pacs.db"

    @property
    def mimir(self) -> Path:  # backups
        return self.root / "mimir"

    @property
    def reports(self) -> Path:
        return self.root / "reports"

    @property
    def incidents(self) -> Path:
        return self.root / "incidents"

    def ensure(self) -> "Realms":
        for p in (self.midgard, self.blob, self.mimir, self.reports, self.incidents):
            p.mkdir(parents=True, exist_ok=True)
        return self


def realms(root: str | Path | None = None) -> Realms:
    base = Path(root or os.environ.get("BIFROST_HOME") or REPO / "runtime")
    return Realms(base.resolve()).ensure()


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or now()).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def pseudonym(value: str) -> str:
    """A stable, non-reversible tag for a patient ID, safe to put in logs."""
    return "pt-" + hashlib.sha256(("bifrost:" + value).encode()).hexdigest()[:10]


def write_report(r: Realms, name: str, data: dict) -> Path:
    path = r.reports / f"{name}.json"
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def read_report(r: Realms, name: str) -> dict | None:
    path = r.reports / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


# ---- console -------------------------------------------------------------------------

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(errors="replace")
if os.name == "nt":
    os.system("")  # turns on ANSI colours in the Windows console

_COLOURS = {"red": 31, "green": 32, "yellow": 33, "blue": 34, "magenta": 35, "cyan": 36, "grey": 90, "bold": 1}
_USE_COLOUR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, colour: str) -> str:
    if not _USE_COLOUR:
        return text
    return f"\033[{_COLOURS[colour]}m{text}\033[0m"


SEVERITY_COLOUR = {"critical": "red", "high": "red", "medium": "yellow", "low": "grey", "ok": "green", "warning": "yellow"}


def sev(level: str) -> str:
    return c(f"{level.upper():<8}", SEVERITY_COLOUR.get(level, "grey"))


def banner(title: str, subtitle: str = "") -> None:
    print()
    print(c("=" * 72, "magenta"))
    print(c(f"  {title}", "bold"))
    if subtitle:
        print(c(f"  {subtitle}", "grey"))
    print(c("=" * 72, "magenta"))

"""Refresh the vendored pathfinding.cloud catalogue (Einherjar's answer key).

pathfinding.cloud (https://github.com/DataDog/pathfinding.cloud, Apache-2.0) is
Datadog's community library of AWS IAM privilege-escalation paths. This script
downloads one commit of it, keeps the fields Einherjar needs, and writes them to
src/bifrost/data/pathfinding-aws.json. Pin a commit so a score can be reproduced:

  uvx --with pyyaml python scripts/refresh_pathfinding.py            # latest commit
  uvx --with pyyaml python scripts/refresh_pathfinding.py <sha>       # a given commit

The YAML is parsed with yaml.safe_load and nothing in it is executed.
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
import urllib.request
from datetime import date
from pathlib import Path

import yaml

REPO = "DataDog/pathfinding.cloud"
OUT = Path(__file__).resolve().parents[1] / "src" / "bifrost" / "data" / "pathfinding-aws.json"


def latest() -> str:
    with urllib.request.urlopen(f"https://api.github.com/repos/{REPO}/commits/HEAD", timeout=30) as r:
        return json.load(r)["sha"]


def main(sha: str | None) -> None:
    sha = sha or latest()
    with urllib.request.urlopen(f"https://codeload.github.com/{REPO}/tar.gz/{sha}", timeout=60) as r:
        archive = tarfile.open(fileobj=io.BytesIO(r.read()), mode="r:gz")
    paths = []
    for member in archive.getmembers():
        parts = member.name.split("/")
        if not member.isfile() or parts[1:4] != ["data", "paths", "aws"] or not member.name.endswith(".yaml"):
            continue
        d = yaml.safe_load(archive.extractfile(member).read())
        prereq = d.get("prerequisites") or {}
        paths.append({
            "id": d["id"],
            "name": d["name"],
            "category": d.get("category"),
            "services": d.get("services") or [],
            "required": [p["permission"] for p in (d.get("permissions") or {}).get("required", [])],
            "prerequisites": [str(x) for x in (prereq.get("admin") or [])] if isinstance(prereq, dict) else [],
            "parent": (d.get("parent") or {}).get("id"),
        })
    paths.sort(key=lambda p: (p["id"].rsplit("-", 1)[0], int(p["id"].rsplit("-", 1)[1])))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "source": f"https://github.com/{REPO}",
        "commit": sha,
        "license": "Apache-2.0",
        "retrieved": date.today().isoformat(),
        "note": "A subset of the fields of each AWS path in data/paths/aws/, unchanged apart from selection.",
        "paths": paths,
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(paths)} AWS paths from {REPO}@{sha[:7]} -> {OUT}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)

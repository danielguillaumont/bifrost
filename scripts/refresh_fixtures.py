"""Re-create the Terraform plan JSON fixtures the unit tests use.

The unit tests check Tyr's laws against real `terraform show -json` output
without needing Terraform installed. Run this after changing terraform/:

    python scripts/refresh_fixtures.py
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from bifrost import realm, terraform
from bifrost.emulator import Yggdrasil
from bifrost.saga import _prepare_pr_workspace

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def scrub(plan: dict) -> dict:
    """Drop the emulator's random local endpoint so fixtures are stable."""
    text = json.dumps(plan)
    plan = json.loads(text)
    for var in plan.get("variables", {}).values():
        if isinstance(var.get("value"), str) and var["value"].startswith("http://127.0.0.1:"):
            var["value"] = "http://127.0.0.1:4566"
    return plan


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        home = realm.Home.at(tmp)
        with Yggdrasil(home) as y:
            asgard = terraform.Workspace(ROOT / "terraform" / "asgard", home, "asgard", y.endpoint, y.odin)
            asgard.init()
            plan = scrub(asgard.plan())
            pr = terraform.Workspace(_prepare_pr_workspace(ROOT, home), home, "loki-pr", y.endpoint, y.odin)
            pr.init()
            pr_plan = scrub(pr.plan())
    FIXTURES.mkdir(parents=True, exist_ok=True)
    (FIXTURES / "plan-asgard.json").write_text(json.dumps(plan, indent=1), encoding="utf-8")
    (FIXTURES / "plan-loki-pr.json").write_text(json.dumps(pr_plan, indent=1), encoding="utf-8")
    print(f"wrote {FIXTURES / 'plan-asgard.json'} and {FIXTURES / 'plan-loki-pr.json'}")


if __name__ == "__main__":
    main()

import json
import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def plan_asgard() -> dict:
    return json.loads((FIXTURES / "plan-asgard.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def plan_loki_pr() -> dict:
    return json.loads((FIXTURES / "plan-loki-pr.json").read_text(encoding="utf-8"))


def pytest_collection_modifyitems(config, items):
    if shutil.which("terraform"):
        return
    skip = pytest.mark.skip(reason="terraform is not on PATH")
    for item in items:
        if "saga" in item.keywords:
            item.add_marker(skip)

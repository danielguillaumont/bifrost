"""Thin wrapper around the terraform CLI (plan, apply, drift checks)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import realm


def available() -> bool:
    return shutil.which("terraform") is not None


@dataclass
class Workspace:
    """One Terraform root module + its own state file under the runtime folder."""

    config_dir: Path
    home: realm.Home
    name: str
    endpoint: str
    admin: realm.Actor

    @property
    def state_file(self) -> Path:
        return self.home.dir("terraform") / f"{self.name}.tfstate"

    @property
    def plan_file(self) -> Path:
        return self.home.dir("terraform") / f"{self.name}.tfplan"

    def _env(self) -> dict:
        env = dict(os.environ)
        env.update({
            "AWS_ACCESS_KEY_ID": self.admin.access_key,
            "AWS_SECRET_ACCESS_KEY": self.admin.secret_key,
            "AWS_REGION": realm.REGION,
            "TF_VAR_aws_endpoint": self.endpoint,
            "TF_VAR_region": realm.REGION,
            "TF_DATA_DIR": str(self.home.dir("terraform", f".{self.name}")),
            "TF_IN_AUTOMATION": "1",
            "CHECKPOINT_DISABLE": "1",
        })
        # Reuse a provider cache if one is set (the container bakes one in).
        env.setdefault("TF_PLUGIN_CACHE_DIR", str(self.home.dir("terraform", "plugin-cache")))
        return env

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["terraform", *args], cwd=self.config_dir, env=self._env(),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if check and proc.returncode not in (0,):
            raise RuntimeError(f"terraform {' '.join(args)} failed:\n{proc.stdout[-3000:]}\n{proc.stderr[-3000:]}")
        return proc

    def init(self) -> None:
        self.run("init", "-input=false", "-no-color", f"-backend-config=path={self.state_file}", "-reconfigure")

    def plan(self) -> dict:
        """terraform plan -> the machine-readable plan JSON Heimdall reads."""
        self.run("plan", "-input=false", "-no-color", "-lock=false", f"-out={self.plan_file}")
        shown = self.run("show", "-json", "-no-color", str(self.plan_file))
        return json.loads(shown.stdout)

    def apply(self) -> None:
        self.run("apply", "-input=false", "-no-color", "-auto-approve", str(self.plan_file))

    def drift(self) -> tuple[int, dict]:
        """plan -detailed-exitcode: 0 = matches code, 2 = live world drifted from code."""
        proc = self.run("plan", "-input=false", "-no-color", "-detailed-exitcode", f"-out={self.plan_file}", check=False)
        if proc.returncode == 1:
            raise RuntimeError(f"terraform plan failed:\n{proc.stderr[-3000:]}")
        shown = self.run("show", "-json", "-no-color", str(self.plan_file))
        return proc.returncode, json.loads(shown.stdout)

    def state(self) -> dict:
        return json.loads(self.run("show", "-json", "-no-color").stdout)

    def outputs(self) -> dict:
        data = json.loads(self.run("output", "-json", "-no-color").stdout)
        return {k: v["value"] for k, v in data.items()}


def changed_resources(plan: dict) -> list[dict]:
    """The resources a plan would create/update/delete, for drift reports."""
    out = []
    for rc in plan.get("resource_changes", []):
        actions = rc["change"]["actions"]
        if actions in (["no-op"], ["read"]):
            continue
        out.append({"address": rc["address"], "actions": actions})
    return out

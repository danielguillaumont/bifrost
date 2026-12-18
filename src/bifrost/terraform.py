"""Thin wrapper around the terraform CLI (plan, apply, drift checks)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import gjallarhorn, leaks, realm


def available() -> bool:
    return shutil.which("terraform") is not None


# Services the emulator answers for. Any other AWS endpoint stays unset (and would fail
# at plan time only if a data source actually calls it).
EMULATED = ("acm", "apigateway", "autoscaling", "cloudformation", "cloudtrail", "cloudwatch", "dynamodb", "ec2", "ecr",
            "ecs", "eks", "elb", "elbv2", "events", "firehose", "iam", "kinesis", "kms", "lambda", "logs", "organizations",
            "rds", "route53", "s3", "secretsmanager", "sns", "sqs", "ssm", "sts")
# Variables a Terraform run may inherit. Everything else (tokens, cloud credentials, CI secrets) stays out
# of reach of the code being planned: file("/proc/self/environ") finds nothing worth stealing.
SAFE_ENV = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
            "LC_CTYPE", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
            "TF_PLUGIN_CACHE_DIR", "TF_LOG", "TF_LOG_PATH", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"}


def sandbox_env(home: Path, cli_config: Path) -> dict:
    """A clean environment: allow-listed variables only, an empty home, no AWS profiles, no instance metadata."""
    home.mkdir(parents=True, exist_ok=True)
    for name in ("aws-config", "aws-credentials"):
        (home / name).write_text("", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k.upper() in SAFE_ENV}
    for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        env[k] = str(home)
    env.update({
        "TF_CLI_CONFIG_FILE": str(cli_config),
        "AWS_CONFIG_FILE": str(home / "aws-config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(home / "aws-credentials"),
        "AWS_EC2_METADATA_DISABLED": "true",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    })
    return env


def emulator_overrides(folder: Path, endpoint: str) -> Path:
    """Point someone else's Terraform at the local emulator without editing it.

    Terraform's override files merge into the original blocks: every `provider "aws"`
    (aliases included) gets the emulator's endpoints, and the backend becomes local,
    so a module written for real AWS (S3 backend, assume_role, its own region) plans
    here with no cloud credentials."""
    aliases: list[str | None] = []
    for tf in sorted(folder.glob("*.tf")):
        if gjallarhorn.is_override(tf.name):
            continue
        aliases += gjallarhorn.aws_providers(tf.read_text(encoding="utf-8", errors="replace"))
    endpoints = "\n".join(f'    {svc} = "{endpoint}"' for svc in EMULATED)
    blocks = ['terraform {\n  backend "local" {}\n}']
    for alias in aliases or [None]:
        blocks.append("provider \"aws\" {\n" + (f'  alias = "{alias}"\n' if alias else "") +
                      "  skip_credentials_validation = true\n  skip_requesting_account_id  = true\n"
                      "  skip_metadata_api_check     = true\n  s3_use_path_style           = true\n"
                      f"  endpoints {{\n{endpoints}\n  }}\n}}")
    # with no provider block of its own, the module gets a plain one (an override can't stand alone)
    name = "bifrost_emulator_override.tf" if aliases else "bifrost_emulator.tf"
    out = folder / name
    out.write_text("# written by bifrost gate: plan against the local AWS emulator\n" + "\n\n".join(blocks) + "\n",
                   encoding="utf-8")
    if not aliases:
        # a backend in a normal file is fine; the provider needs a region there
        out.write_text(out.read_text(encoding="utf-8").replace('provider "aws" {\n', 'provider "aws" {\n  region = "us-east-1"\n', 1),
                       encoding="utf-8")
    return out


@dataclass
class Workspace:
    """One Terraform root module + its own state file under the runtime folder."""

    config_dir: Path
    home: realm.Home
    name: str
    endpoint: str
    admin: realm.Actor
    allowed_providers: tuple[str, ...] = gjallarhorn.ALLOWED_PROVIDERS

    @property
    def state_file(self) -> Path:
        return self.home.dir("terraform") / f"{self.name}.tfstate"

    @property
    def plan_file(self) -> Path:
        return self.home.dir("terraform") / f"{self.name}.tfplan"

    def _env(self) -> dict:
        cli_config = self.home.dir("terraform") / f"{self.name}.tfrc"
        cli_config.write_text(gjallarhorn.cli_config(self.allowed_providers), encoding="utf-8")
        env = sandbox_env(self.home.dir("terraform", "sandbox", self.name), cli_config)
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
        os.makedirs(env["TF_PLUGIN_CACHE_DIR"], exist_ok=True)
        return env

    def run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            ["terraform", *args], cwd=self.config_dir, env=self._env(),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if check and proc.returncode not in (0,):
            # Terraform errors quote values; whatever they quote must not leave the runner as a secret
            out, _ = leaks.scrub(f"{proc.stdout[-3000:]}\n{proc.stderr[-3000:]}")
            raise RuntimeError(f"terraform {' '.join(args)} failed:\n{out}")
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

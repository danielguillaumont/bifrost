"""Shared constants, paths, and the AWS client factory used by every actor."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config

REGION = "ca-central-1"
ACCOUNT_ID = "123456789012"  # the emulator's account

VAULT_BUCKET = "asgard-baldr-vault"  # crown jewels: what Loki is after
CROWN_JEWEL_BUCKETS = {VAULT_BUCKET}
TRAIL_NAME = "asgard-trail"
ORG_ID = "o-asgard7k2m9q"  # the AWS Organization Asgard's account lives in

# Asgard's network. The app reaches S3 through a gateway VPC endpoint, so its S3
# calls carry aws:SourceVpc (the id is symbolic offline; Terraform makes the real one).
VPC_ID = "vpc-asgard"
VPC_CIDR = "10.20.0.0/16"
GATEWAY_ENDPOINT_SERVICES = {"s3"}

# Where each actor's API calls come from. Ratatoskr writes these into every
# audit event as sourceIPAddress, exactly like CloudTrail does.
IP_TERRAFORM = "10.20.0.10"   # CI runner inside the network
IP_APP = "10.20.1.15"         # Freyr's app server
IP_HODR = "10.20.5.9"         # an engineer's laptop on the VPN
IP_THOR = "10.20.9.10"        # the automated responder
IP_HUGINN = "10.20.9.11"      # the read-only posture scanner
IP_AGENT = "10.20.3.40"       # the support AI agent's runtime (AgentCore in VPC mode)
IP_LOKI = "203.0.113.66"      # the internet (TEST-NET-3, reserved for docs)

UA_APP = "freyr-app/2.3 Boto3/1.x"
UA_EC2_IMDS = "ec2.amazonaws.com"  # EC2 refreshing an instance role's credentials
UA_HODR = "aws-cli/2.15.0 Python/3.11.6 Windows/11 exe/AMD64"
UA_AGENT = "support-agent/1.4 strands-agents/1.x Boto3/1.x"
UA_LOKI = "aws-cli/2.15.0 Python/3.11.6 Linux/6.5.0-kali3-amd64 exe/x86_64.kali"


def repo_root() -> Path:
    """The folder that holds terraform/ (the working directory, or the source checkout)."""
    for base in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (base / "terraform" / "asgard").is_dir():
            return base
    sys.exit("Can't find terraform/asgard. Run bifrost from the repository root.")


@dataclass
class Home:
    """All runtime output lives under one folder (default ./runtime)."""

    root: Path

    @classmethod
    def at(cls, path: str | Path | None = None) -> "Home":
        root = Path(path or os.environ.get("BIFROST_HOME") or Path.cwd() / "runtime").resolve()
        root.mkdir(parents=True, exist_ok=True)
        return cls(root)

    def dir(self, *parts: str) -> Path:
        p = self.root.joinpath(*parts)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def trail_file(self) -> Path:
        return self.dir("trail") / "events.jsonl"

    @property
    def reports(self) -> Path:
        return self.dir("reports")


@dataclass
class Actor:
    """Someone (or something) calling the AWS API."""

    name: str
    access_key: str
    secret_key: str
    ip: str
    user_agent: str = "Boto3/1.x"
    session_token: str | None = None  # set for temporary (STS) credentials


def client(service: str, actor: Actor, endpoint: str, region: str = REGION):
    """A boto3 client that signs as `actor` and reports the actor's source IP."""
    c = boto3.client(
        service,
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=actor.access_key,
        aws_secret_access_key=actor.secret_key,
        aws_session_token=actor.session_token,
        config=Config(
            s3={"addressing_style": "path"},
            retries={"max_attempts": 1, "mode": "standard"},
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        ),
    )

    def tag_origin(request, **_):
        # Added after signing, so it never affects the SigV4 signature.
        request.headers["X-Forwarded-For"] = actor.ip
        request.headers["User-Agent"] = actor.user_agent

    c.meta.events.register("before-send.*.*", tag_origin)
    return c


INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def is_internal(ip: str) -> bool:
    """RFC 1918 or loopback. (Not ipaddress.is_private: that also counts the
    documentation ranges, like Loki's 203.0.113.0/24, as private.)"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False  # AWS service principals ("cloudtrail.amazonaws.com") aren't IPs
    return any(addr in net for net in INTERNAL_NETWORKS)


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(ts: datetime | None = None) -> str:
    ts = ts or now()
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def parse_time(s: str) -> datetime:
    s = s.replace("Z", "+00:00")
    return datetime.fromisoformat(s)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def write_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


# --- console output -------------------------------------------------------

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
SEV_COLOR = {"critical": "35", "high": "31", "medium": "33", "low": "36", "info": "37"}


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def say(text: str = "") -> None:
    print(text, flush=True)


def act(number: int, god: str, title: str) -> None:
    say()
    say(paint(f"━━ Act {number} · {god} · {title} ", "1;36") + paint("━" * max(0, 50 - len(god) - len(title)), "36"))


def sev(level: str) -> str:
    return paint(level.upper().ljust(8), SEV_COLOR.get(level, "37"))

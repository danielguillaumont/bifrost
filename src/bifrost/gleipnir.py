"""Gleipnir: the fetter that bound Fenrir. Guardrails, proven before rollout.

The SCPs live in terraform/gleipnir/scp/*.json (deployed by that Terraform
module). An SCP that blocks a real workload causes an outage, so nobody rolls
one out on faith. Gleipnir replays the account's real CloudTrail history
through the guardrails with Forseti (the policy engine) and reports:

  - attack calls each guardrail would have denied (and the first one it stops)
  - legitimate calls each guardrail would have broken (this must be zero)

That's the same impact analysis AWS recommends before attaching an SCP, done
offline and repeatably, so it can run in CI on every change to a guardrail.

What it models: SCPs apply to every IAM user and role in the account, including
admins; they never apply to AWS service principals, and they never grant.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from . import forseti, realm
from .muninn import INSTANCE_SESSION

FULL_AWS_ACCESS = ("FullAWSAccess", {"Version": "2012-10-17",
                                     "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
ALLOW_ALL = [("identity", {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})]
SCP_SIZE_LIMIT = 5120  # characters, AWS Organizations quota

# API operation -> IAM action, where they differ (CloudTrail logs the operation).
ACTION_ALIASES = {
    "s3:ListObjects": "s3:ListBucket", "s3:ListObjectsV2": "s3:ListBucket", "s3:HeadBucket": "s3:ListBucket",
    "s3:ListBuckets": "s3:ListAllMyBuckets", "s3:HeadObject": "s3:GetObject",
    "s3:ListObjectVersions": "s3:ListBucketVersions", "s3:DeleteObjects": "s3:DeleteObject",
    "s3:DeleteBucketPublicAccessBlock": "s3:PutBucketPublicAccessBlock",
}


def folder(kind: str = "scp") -> Path:
    return realm.repo_root() / "terraform" / "gleipnir" / kind


def load_rcps(path: Path | None = None) -> list[tuple[str, dict]]:
    """[(name, RCP document)]: the resource-side guardrails."""
    return load(path or folder("rcp"))


def load(path: Path | None = None) -> list[tuple[str, dict]]:
    """[(guardrail name, SCP document)] sorted by file name."""
    out = []
    for f in sorted((path or folder()).glob("*.json")):
        out.append((f.stem, json.loads(f.read_text(encoding="utf-8"))))
    return out


def size(doc: dict) -> int:
    """SCP size as AWS counts it (whitespace removed)."""
    return len(json.dumps(doc, separators=(",", ":")))


# --------------------------------------------------------------------------
# CloudTrail record -> policy evaluation request
# --------------------------------------------------------------------------

def to_request(e: dict, tags: dict[str, dict] | None = None) -> forseti.Request | None:
    """The request an SCP would have seen. None if SCPs don't apply to the caller.
    tags: principal ARN -> its tags (CloudTrail doesn't record them; the inventory does). They become
    aws:PrincipalTag/<key>, which tag-keyed SCPs such as 08 (AI agents) depend on."""
    ident = e.get("userIdentity") or {}
    kind = ident.get("type")
    if kind in ("AWSService", "Anonymous", None) or not ident.get("arn"):
        return None
    service = e.get("eventSource", "").split(".", 1)[0]
    action = f"{service}:{e.get('eventName')}"
    action = ACTION_ALIASES.get(action, action)
    p = e.get("requestParameters") or {}
    if service == "s3" and p.get("bucketName"):
        resource = f"arn:aws:s3:::{p['bucketName']}" + (f"/{p['key']}" if p.get("key") else "")
    elif service == "iam" and p.get("userName"):
        resource = f"arn:aws:iam::{realm.ACCOUNT_ID}:user/{p['userName']}"
    elif service == "events" and (p.get("resourceARN") or p.get("name") or p.get("rule")):
        resource = p.get("resourceARN") or \
            f"arn:aws:events:{e.get('awsRegion', realm.REGION)}:{realm.ACCOUNT_ID}:rule/{p.get('name') or p.get('rule')}"
    else:
        resource = "*"
    principal_arn = ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn") or ident["arn"]
    ctx = {
        "aws:PrincipalArn": principal_arn,
        "aws:PrincipalAccount": ident.get("accountId", realm.ACCOUNT_ID),
        "aws:RequestedRegion": e.get("awsRegion", realm.REGION),
        "aws:CurrentTime": e.get("eventTime"),
        "aws:ViaAWSService": "false",
        "aws:SecureTransport": "true",
        "aws:PrincipalIsAWSService": "false",
        "aws:ResourceOrgID": realm.ORG_ID,
    }
    if ctx["aws:PrincipalAccount"] == realm.ACCOUNT_ID:
        ctx["aws:PrincipalOrgID"] = realm.ORG_ID
    for k, v in ((tags or {}).get(principal_arn) or {}).items():
        ctx[f"aws:PrincipalTag/{k}"] = v
    try:
        ip = ipaddress.ip_address(e.get("sourceIPAddress", ""))
        ctx["aws:SourceIp"] = e["sourceIPAddress"]
        if service in realm.GATEWAY_ENDPOINT_SERVICES and ip in ipaddress.ip_network(realm.VPC_CIDR):
            ctx["aws:SourceVpc"] = realm.VPC_ID          # reached S3 through the VPC's gateway endpoint
            ctx["aws:VpcSourceIp"] = e["sourceIPAddress"]
    except ValueError:
        pass
    session = ident["arn"].rsplit("/", 1)[-1]
    if kind == "AssumedRole" and INSTANCE_SESSION.match(session):
        # EC2 adds these to every request signed with an instance role's credentials
        ctx["ec2:SourceInstanceARN"] = f"arn:aws:ec2:{ctx['aws:RequestedRegion']}:{ctx['aws:PrincipalAccount']}:instance/{session}"
        ctx["aws:ec2InstanceSourceVPC"] = realm.VPC_ID
    return forseti.Request(ident["arn"], action, resource, ctx)


def check(req: forseti.Request, scps: list[tuple[str, dict]]) -> forseti.Decision:
    """Would these SCPs (on top of FullAWSAccess) allow the request? Identity policies
    are set to allow-all so only the guardrails decide."""
    return forseti.evaluate(req, identity=ALLOW_ALL, scps=[FULL_AWS_ACCESS, *scps])


# --------------------------------------------------------------------------
# Replay
# --------------------------------------------------------------------------

def replay(events: list[dict], scps: list[tuple[str, dict]], attack_keys: set[str], attack_ips: set[str],
           alerts: list[dict] | None = None) -> dict:
    """Replay every recorded call through the guardrails.

    attack_keys / attack_ips: what Muninn's incident attributes to the attacker.
    Every other call is legitimate traffic that must keep working.
    """
    by_name = {name: [(name, doc)] for name, doc in scps}
    attack, legit, skipped = [], [], 0
    for e in events:
        req = to_request(e)
        if req is None:
            skipped += 1
            continue
        key = (e.get("userIdentity") or {}).get("accessKeyId")
        ip = e.get("sourceIPAddress", "")
        # Attack traffic: anything from the attacker's IPs, or a stolen key used off-network.
        # The same key's earlier use from the office VPN was its owner: legitimate.
        is_attack = ip in attack_ips or (key in attack_keys and not realm.is_internal(ip))
        if not is_attack and e.get("errorCode"):
            continue  # a legitimate call that already failed can't be broken
        blocked_by = [name for name in by_name if not check(req, by_name[name])]
        row = {"eventID": e.get("eventID"), "time": e.get("eventTime"), "action": req.action,
               "who": req.principal.rsplit("/", 1)[-1], "ip": e.get("sourceIPAddress"),
               "blocked_by": blocked_by, "combined": "deny" if not check(req, scps) else "allow"}
        (attack if is_attack else legit).append(row)

    guardrails = []
    for name, doc in scps:
        stopped = [r for r in attack if name in r["blocked_by"]]
        broken = [r for r in legit if name in r["blocked_by"]]
        guardrails.append({
            "name": name, "statements": len(forseti.statements(doc)), "size": size(doc),
            "attack_calls_blocked": len(stopped), "legit_calls_broken": len(broken),
            "first_stop": stopped[0] if stopped else None, "broken": broken[:5],
        })

    techniques = []
    for a in alerts or []:
        rows = [r for r in attack if r["eventID"] in set(a["event_ids"])]
        if rows:
            techniques.append({"detection": a["detection"], "technique": a["technique"], "tactic": a["tactic"],
                               "title": a["title"], "calls": len(rows),
                               "blocked": all(r["combined"] == "deny" for r in rows),
                               "blocked_by": sorted({g for r in rows for g in r["blocked_by"]})})

    let_through = [r for r in attack if r["combined"] == "allow"]
    return {
        "guardrails": guardrails,
        "attack_calls": len(attack),
        "attack_blocked": len(attack) - len(let_through),
        "attack_let_through": sorted({r["action"] for r in let_through}),
        "legit_calls": len(legit),
        "legit_broken": sum(1 for r in legit if r["combined"] == "deny"),
        "service_calls_skipped": skipped,
        "techniques": techniques,
        "first_attack_stop": next((r for r in attack if r["combined"] == "deny"), None),
    }

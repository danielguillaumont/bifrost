"""Muninn ("memory"): Odin's raven that remembers everything that happened.

Threat detection over CloudTrail records (detection as code). Each detection
is a small function over the standard CloudTrail record shape, tagged with its
MITRE ATT&CK technique. Alerts are then correlated into incidents: alerts
that share an attacker source IP or an access key become one incident, so two
identities used by one attacker show up as one story, not seven tickets.

Works on the emulator's trail and on a real CloudTrail export:
    bifrost muninn path/to/cloudtrail/*.json
Industry equivalents: GuardDuty, Security Hub, a SIEM (Splunk, Sentinel) with
Sigma rules. Three of these detections also ship as real-time EventBridge
rules in terraform/asgard/detection.tf.
"""

from __future__ import annotations

import gzip
import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import timedelta
from pathlib import Path

from . import realm

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
TACTIC_ORDER = ["Initial Access", "Discovery", "Privilege Escalation", "Defense Evasion", "Persistence",
                "Collection", "Exfiltration", "Impact"]

ADMIN_POLICY_ARNS = {"arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/IAMFullAccess"}


@dataclass
class Detection:
    id: str
    title: str
    severity: str
    technique: str
    tactic: str
    why: str
    realtime: bool = False   # also deployed as an EventBridge rule
    check: object = None


@dataclass
class Alert:
    detection: str
    title: str
    severity: str
    technique: str
    tactic: str
    first_seen: str
    last_seen: str
    identity: str
    access_keys: list
    source_ips: list
    summary: str
    event_ids: list

    def to_dict(self) -> dict:
        return asdict(self)


DETECTIONS: list[Detection] = []


def detection(**meta):
    def register(fn):
        DETECTIONS.append(Detection(check=fn, **meta))
        return fn
    return register


# --------------------------------------------------------------------------
# Helpers over CloudTrail records
# --------------------------------------------------------------------------

def who(e: dict) -> str:
    u = e.get("userIdentity") or {}
    if u.get("type") == "AssumedRole":
        return u.get("arn", "").rsplit("/", 2)[-2] if "/" in u.get("arn", "") else u.get("arn", "")
    return u.get("userName") or u.get("arn") or u.get("invokedBy") or u.get("principalId") or "anonymous"


def key_of(e: dict) -> str | None:
    return (e.get("userIdentity") or {}).get("accessKeyId")


def params(e: dict) -> dict:
    return e.get("requestParameters") or {}


def is_pipeline(e: dict) -> bool:
    """The Terraform deploy pipeline is allowed to manage IAM (allow-list it)."""
    return "Terraform/" in (e.get("userAgent") or "") and realm.is_internal(e.get("sourceIPAddress", ""))


def _policy_is_admin(doc) -> bool:
    if not doc:
        return False
    try:
        data = json.loads(doc) if isinstance(doc, str) else doc
    except ValueError:
        return False
    stmts = data.get("Statement", [])
    stmts = stmts if isinstance(stmts, list) else [stmts]
    for st in stmts:
        acts = st.get("Action", [])
        acts = acts if isinstance(acts, list) else [acts]
        res = st.get("Resource", [])
        res = res if isinstance(res, list) else [res]
        if st.get("Effect") == "Allow" and ("*" in acts or "iam:*" in acts) and "*" in res:
            return True
    return False


def _bursts(events: list[dict], window: timedelta, minimum: int):
    """Yield runs of >= minimum events that all fall inside one time window."""
    events = sorted(events, key=lambda e: e["eventTime"])
    start = 0
    best: list[dict] = []
    for end in range(len(events)):
        t_end = realm.parse_time(events[end]["eventTime"])
        while realm.parse_time(events[start]["eventTime"]) < t_end - window:
            start += 1
        if end - start + 1 >= minimum and end - start + 1 > len(best):
            best = events[start:end + 1]
    if best:
        yield best


# --------------------------------------------------------------------------
# Detections
# --------------------------------------------------------------------------

@detection(id="MUN-01", title="Access key used from a new external IP", severity="high",
           technique="T1078.004", tactic="Initial Access",
           why="A key that has only ever been used inside the network suddenly calls AWS from the internet.")
def new_external_ip(events):
    seen: dict[str, set] = defaultdict(set)
    hits = []
    for e in sorted(events, key=lambda e: e["eventTime"]):
        k, ip = key_of(e), e.get("sourceIPAddress", "")
        if not k:
            continue
        if not realm.is_internal(ip) and seen[k] and ip not in seen[k] and all(realm.is_internal(x) for x in seen[k]):
            hits.append([e])
        seen[k].add(ip)
    return hits


@detection(id="MUN-02", title="Discovery burst with access denied errors", severity="medium",
           technique="T1580", tactic="Discovery",
           why="Someone probing what a credential can do produces a burst of AccessDenied errors.")
def denied_burst(events):
    by_key = defaultdict(list)
    for e in events:
        if e.get("errorCode") in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation") and key_of(e):
            by_key[key_of(e)].append(e)
    return [b for evs in by_key.values() for b in _bursts(evs, timedelta(minutes=10), 3)]


@detection(id="MUN-03", title="Identity granted administrator permissions", severity="critical",
           technique="T1098.003", tactic="Privilege Escalation", realtime=True,
           why="An inline admin policy or AdministratorAccess attached outside the pipeline is privilege escalation.")
def admin_granted(events):
    hits = []
    for e in events:
        if e.get("errorCode") or is_pipeline(e):
            continue
        name, p = e.get("eventName"), params(e)
        inline_admin = name in ("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy") and _policy_is_admin(p.get("policyDocument"))
        managed_admin = name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and p.get("policyArn") in ADMIN_POLICY_ARNS
        if inline_admin or managed_admin:
            hits.append([e])
    return hits


@detection(id="MUN-04", title="Audit logging stopped or changed", severity="critical",
           technique="T1562.008", tactic="Defense Evasion", realtime=True,
           why="Attackers turn off CloudTrail so their next steps aren't recorded.")
def logging_tampered(events):
    return [[e] for e in events
            if e.get("eventName") in ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors")
            and not e.get("errorCode") and not is_pipeline(e)]


@detection(id="MUN-05", title="IAM user or access key created outside the pipeline", severity="high",
           technique="T1136.003", tactic="Persistence",
           why="New users and long-lived keys should only ever come from Terraform; anything else is a possible backdoor.")
def iam_created(events):
    return [[e] for e in events
            if e.get("eventName") in ("CreateUser", "CreateAccessKey", "CreateLoginProfile")
            and not e.get("errorCode") and not is_pipeline(e)]


@detection(id="MUN-06", title="Bulk read of crown-jewel data from outside the network", severity="high",
           technique="T1530", tactic="Collection",
           why="Many GetObject calls on the most sensitive bucket from an internet IP looks like data theft.")
def bulk_read(events):
    by_key = defaultdict(list)
    for e in events:
        p = params(e)
        if (e.get("eventName") == "GetObject" and p.get("bucketName") in realm.CROWN_JEWEL_BUCKETS
                and not e.get("errorCode") and not realm.is_internal(e.get("sourceIPAddress", ""))):
            by_key[key_of(e)].append(e)
    return [b for evs in by_key.values() for b in _bursts(evs, timedelta(minutes=10), 5)]


@detection(id="MUN-07", title="Mass overwrite of crown-jewel data (ransomware pattern)", severity="critical",
           technique="T1486", tactic="Impact",
           why="Rewriting many objects in a short time from outside the network is how cloud ransomware works.")
def mass_overwrite(events):
    by_key = defaultdict(list)
    for e in events:
        p = params(e)
        if (e.get("eventName") in ("PutObject", "DeleteObject", "DeleteObjects", "CopyObject")
                and p.get("bucketName") in realm.CROWN_JEWEL_BUCKETS and not e.get("errorCode")
                and not realm.is_internal(e.get("sourceIPAddress", ""))):
            by_key[key_of(e)].append(e)
    return [b for evs in by_key.values() for b in _bursts(evs, timedelta(minutes=10), 5)]


@detection(id="MUN-08", title="KMS key scheduled for deletion or disabled", severity="critical",
           technique="T1485", tactic="Impact", realtime=True,
           why="Deleting the key makes every object it encrypted unreadable forever.")
def kms_destroy(events):
    return [[e] for e in events
            if e.get("eventName") in ("ScheduleKeyDeletion", "DisableKey") and not e.get("errorCode")]


WEB_PORTS = {80, 443}


def open_ingress(p: dict) -> list[dict]:
    """Internet-open rules in an AuthorizeSecurityGroupIngress request. Handles the
    CloudTrail shape (ipPermissions.items[].ipRanges.items[].cidrIp) and the raw
    query shape (IpPermissions.1.IpRanges.1.CidrIp) the emulator records."""
    rules = []
    perms = (p.get("ipPermissions") or {}).get("items") if isinstance(p.get("ipPermissions"), dict) else None
    if perms:
        for perm in perms:
            cidrs = [r.get("cidrIp") for r in (perm.get("ipRanges") or {}).get("items", [])]
            cidrs += [r.get("cidrIpv6") for r in (perm.get("ipv6Ranges") or {}).get("items", [])]
            rules.append({"from": perm.get("fromPort"), "to": perm.get("toPort"),
                          "protocol": perm.get("ipProtocol"), "cidrs": cidrs})
    else:
        grouped: dict[str, dict] = defaultdict(lambda: {"cidrs": []})
        for k, v in p.items():
            parts = k.split(".")
            if len(parts) >= 3 and parts[0].lower() == "ippermissions":
                g = grouped[parts[1]]
                field = parts[2].lower()
                if field in ("fromport", "toport", "ipprotocol"):
                    g[{"fromport": "from", "toport": "to", "ipprotocol": "protocol"}[field]] = v
                elif field in ("ipranges", "ipv6ranges") and parts[-1].lower() in ("cidrip", "cidripv6"):
                    g["cidrs"].append(v)
        rules = list(grouped.values())
    out = []
    for r in rules:
        if not {"0.0.0.0/0", "::/0"} & set(r["cidrs"]):
            continue
        lo, hi = int(r.get("from") or 0), int(r.get("to") or 65535)
        if str(r.get("protocol")) != "-1" and lo == hi and lo in WEB_PORTS:
            continue  # public HTTP(S) is a normal web front door
        out.append({**r, "from": lo, "to": hi})
    return out


@detection(id="MUN-09", title="Security group opened to the internet (non-web port)", severity="high",
           technique="T1562.007", tactic="Defense Evasion", realtime=True,
           why="A firewall rule opening SSH/RDP/databases to 0.0.0.0/0 outside the pipeline is ClickOps or an attacker.")
def sg_opened(events):
    return [[e] for e in events
            if e.get("eventName") == "AuthorizeSecurityGroupIngress" and not e.get("errorCode")
            and not is_pipeline(e) and open_ingress(params(e))]


# --------------------------------------------------------------------------
# Running, correlating, loading
# --------------------------------------------------------------------------

def detect(events: list[dict]) -> list[Alert]:
    alerts = []
    for d in DETECTIONS:
        for group in d.check(events):
            group = sorted(group, key=lambda e: e["eventTime"])
            first = group[0]
            names = sorted({e["eventName"] for e in group})
            target = params(first).get("userName") or params(first).get("name") or params(first).get("bucketName") \
                or params(first).get("keyId") or params(first).get("groupId") or ""
            summary = f"{who(first)} → {', '.join(names)}" + (f" ({len(group)} calls)" if len(group) > 1 else "") \
                + (f" on {target}" if target and len(group) == 1 else "")
            alerts.append(Alert(
                d.id, d.title, d.severity, d.technique, d.tactic,
                first["eventTime"], group[-1]["eventTime"], who(first),
                sorted({key_of(e) for e in group if key_of(e)}),
                sorted({e.get("sourceIPAddress", "") for e in group}),
                summary, [e.get("eventID") for e in group],
            ))
    alerts.sort(key=lambda a: a.first_seen)
    return alerts


def correlate(alerts: list[Alert]) -> list[dict]:
    """Union alerts that share an external source IP or an access key."""
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, a in enumerate(alerts):
        links = [f"key:{k}" for k in a.access_keys] + [f"ip:{ip}" for ip in a.source_ips if not realm.is_internal(ip)]
        for link in links:
            if link in owner:
                parent[find(i)] = find(owner[link])
            else:
                owner[link] = i

    groups: dict[int, list[Alert]] = defaultdict(list)
    for i, a in enumerate(alerts):
        groups[find(i)].append(a)

    incidents = []
    for n, members in enumerate(sorted(groups.values(), key=lambda g: g[0].first_seen), start=1):
        sev = min((a.severity for a in members), key=SEVERITY_ORDER.index)
        tactics = sorted({a.tactic for a in members}, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99)
        incidents.append({
            "id": f"INC-{n:03d}",
            "severity": sev,
            "title": f"{'Account compromise' if len(tactics) >= 3 else members[0].title} via {members[0].identity}",
            "first_seen": members[0].first_seen,
            "last_seen": max(a.last_seen for a in members),
            "identities": sorted({a.identity for a in members}),
            "access_keys": sorted({k for a in members for k in a.access_keys}),
            "source_ips": sorted({ip for a in members for ip in a.source_ips}),
            "tactics": tactics,
            "techniques": sorted({a.technique for a in members}),
            "alerts": [a.to_dict() for a in members],
        })
    return incidents


def load(paths: list[str | Path]) -> list[dict]:
    """Read CloudTrail records: .jsonl (one per line), .json / .json.gz ({"Records": [...]})."""
    events = []
    for p in map(Path, paths):
        raw = gzip.decompress(p.read_bytes()).decode() if p.suffix == ".gz" else p.read_text(encoding="utf-8")
        if p.suffix == ".jsonl":
            events += [json.loads(line) for line in raw.splitlines() if line.strip()]
        else:
            data = json.loads(raw)
            events += data.get("Records", []) if isinstance(data, dict) else data
    return events


def watch(events: list[dict]) -> dict:
    alerts = detect(events)
    return {
        "events": len(events),
        "alerts": [a.to_dict() for a in alerts],
        "incidents": correlate(alerts),
        "detections": [{k: v for k, v in asdict(d).items() if k != "check"} for d in DETECTIONS],
    }

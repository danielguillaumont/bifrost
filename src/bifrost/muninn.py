"""Muninn ("memory"): Odin's raven that remembers everything that happened.

Threat detection over CloudTrail records (detection as code). Each detection
is a small function over the standard CloudTrail record shape, tagged with its
MITRE ATT&CK technique. Alerts are then correlated into incidents: alerts
that share an attacker source IP or an access key become one incident, so two
identities used by one attacker show up as one story, not seven tickets.

Works on the emulator's trail and on a real CloudTrail export:
    bifrost muninn path/to/cloudtrail/*.json
Industry equivalents: GuardDuty, Security Hub, a SIEM (Splunk, Sentinel) with
Sigma rules. The most urgent detections also ship as real-time EventBridge
rules in terraform/asgard/detection.tf.
"""

from __future__ import annotations

import gzip
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import timedelta
from pathlib import Path

from . import realm

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
TACTIC_ORDER = ["Initial Access", "Credential Access", "Discovery", "Privilege Escalation", "Defense Evasion",
                "Persistence", "Collection", "Exfiltration", "Impact"]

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


INSTANCE_SESSION = re.compile(r"^i-[0-9a-f]{8,17}$")  # EC2 names an instance role's session after the instance


@detection(id="MUN-10", title="EC2 instance credentials used from outside AWS", severity="high",
           technique="T1552.005", tactic="Credential Access",
           why="An instance role's temporary keys only ever come from that instance; the same keys calling AWS from "
               "an internet IP means they were stolen (SSRF to the metadata service, a leaked crash dump).")
def instance_creds_outside(events):
    by_key = defaultdict(list)
    for e in events:
        u = e.get("userIdentity") or {}
        session = (u.get("arn") or "").rsplit("/", 1)[-1]
        ip = e.get("sourceIPAddress", "")
        if u.get("type") == "AssumedRole" and INSTANCE_SESSION.match(session) and _is_ip(ip) and not realm.is_internal(ip):
            by_key[key_of(e)].append(e)
    return list(by_key.values())


def _is_ip(value: str) -> bool:
    return bool(re.match(r"^[0-9a-fA-F.:]+$", value or "")) and any(c.isdigit() for c in value)


def _outside_principals(policy: dict) -> list[str]:
    """Principals an Allow statement grants that are outside this account (or everyone)."""
    out = []
    stmts = policy.get("Statement", [])
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if st.get("Effect") != "Allow":
            continue
        pr = st.get("Principal")
        values = [pr] if isinstance(pr, str) else (pr or {}).get("AWS", []) if isinstance(pr, dict) else []
        for v in values if isinstance(values, list) else [values]:
            account = v.split(":")[4] if str(v).startswith("arn:") else str(v)
            if v == "*" or account != realm.ACCOUNT_ID:
                out.append(str(v))
    return out


PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}


@detection(id="MUN-11", title="Bucket exposed outside the account", severity="critical",
           technique="T1537", tactic="Exfiltration", realtime=True,
           why="A bucket policy granting another account or everyone, a public ACL, or a weakened public access "
               "block lets data leave without a single GetObject in your own trail.")
def bucket_exposed(events):
    hits = []
    for e in events:
        if e.get("errorCode") or is_pipeline(e):
            continue
        name, p = e.get("eventName"), params(e)
        exposed = (name == "PutBucketPolicy" and _outside_principals(p.get("bucketPolicy") or {})) \
            or (name in ("PutBucketAcl", "CreateBucket") and p.get("x-amz-acl") in PUBLIC_ACLS) \
            or (name in ("PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock")
                and not all((p.get("PublicAccessBlockConfiguration") or {}).values() or [False]))
        if exposed:
            hits.append([e])
    return hits


@detection(id="MUN-12", title="Role trust policy changed outside the pipeline", severity="high",
           technique="T1098", tactic="Persistence", realtime=True,
           why="Rewriting who may assume a role is a quiet backdoor: the role keeps its permissions and gains a new owner.")
def trust_changed(events):
    return [[e] for e in events
            if e.get("eventName") == "UpdateAssumeRolePolicy" and not e.get("errorCode") and not is_pipeline(e)]


ALERTING_RULE_PREFIX = "muninn-"


@detection(id="MUN-13", title="Security alerting disabled or rerouted", severity="critical",
           technique="T1562.001", tactic="Defense Evasion", realtime=True,
           why="Switching off the alarms comes before the real attack: a disabled rule, removed target or deleted "
               "alert topic means the next detection never pages anyone.")
def alerting_tampered(events):
    hits = []
    for e in events:
        if e.get("errorCode") or is_pipeline(e):
            continue
        name, p = e.get("eventName"), params(e)
        rule = p.get("name") or p.get("rule") or ""
        if (name in ("DisableRule", "DeleteRule", "RemoveTargets", "PutRule") and rule.startswith(ALERTING_RULE_PREFIX)) \
                or name in ("DeleteTopic", "Unsubscribe"):
            hits.append([e])
    return hits


@detection(id="MUN-14", title="New access key first used from the internet", severity="high",
           technique="T1078.004", tactic="Initial Access",
           why="Everyone here works through the VPN, so a user's key whose very first call comes from the internet "
               "was minted for someone outside: a backdoor key, or one created by a compromised helpdesk account.")
def new_key_external(events):
    first: dict[str, dict] = {}
    for e in sorted(events, key=lambda e: e["eventTime"]):
        u = e.get("userIdentity") or {}
        if u.get("type") == "IAMUser" and key_of(e):
            first.setdefault(key_of(e), e)
    return [[e] for e in first.values() if _is_ip(e.get("sourceIPAddress", "")) and not realm.is_internal(e["sourceIPAddress"])]


@detection(id="MUN-15", title="Workload role assumed by a person", severity="high",
           technique="T1078.004", tactic="Privilege Escalation",
           why="Workload roles (role/service/) are assumed by their AWS service and nothing else. A user or another "
               "role assuming one is borrowing the app's permissions: often the second half of a trust-policy hijack.")
def workload_role_assumed(events):
    hits = []
    for e in events:
        u = e.get("userIdentity") or {}
        if (e.get("eventName") == "AssumeRole" and not e.get("errorCode") and u.get("type") in ("IAMUser", "AssumedRole")
                and ":role/service/" in params(e).get("roleArn", "") and not is_pipeline(e)):
            hits.append([e])
    return hits


AGENT_DESTRUCTIVE = re.compile(r"^(Delete|Put\w*Policy|Attach|Detach|Create(AccessKey|User|LoginProfile|PolicyVersion)|"
                               r"Update(AssumeRolePolicy|LoginProfile|Trail)|PutBucket(Versioning|Lifecycle|Acl)|"
                               r"ScheduleKeyDeletion|DisableKey|DisableRule|RemoveTargets|StopLogging|PutEventSelectors|"
                               r"AuthorizeSecurityGroupIngress|Tag|Untag)")


@detection(id="MUN-16", title="AI agent made a destructive or permission-changing call", severity="critical",
           technique="T1485", tactic="Impact", realtime=True,
           why="An AI agent's identity (role path /agent/) answers tickets and reads records; it has no business "
               "deleting data or touching IAM. When it does, someone's text is steering it: prompt injection.")
def agent_destructive(events):
    by_session = defaultdict(list)
    for e in events:
        u = e.get("userIdentity") or {}
        issuer = ((u.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn", "")
        if u.get("type") == "AssumedRole" and ":role/agent/" in issuer and AGENT_DESTRUCTIVE.match(e.get("eventName", "")):
            by_session[u.get("arn")].append(e)
    return list(by_session.values())


# --------------------------------------------------------------------------
# Running, correlating, loading
# --------------------------------------------------------------------------

def detect(events: list[dict], detections: list[Detection] | None = None) -> list[Alert]:
    alerts = []
    for d in DETECTIONS if detections is None else detections:
        for group in d.check(events):
            group = sorted(group, key=lambda e: e["eventTime"])
            first = group[0]
            names = sorted({e["eventName"] for e in group})
            target = params(first).get("userName") or params(first).get("roleName") or params(first).get("name") \
                or params(first).get("rule") or params(first).get("bucketName") or params(first).get("keyId") \
                or params(first).get("groupId") or ""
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


# --------------------------------------------------------------------------
# OCSF: the open schema AWS Security Lake and most SIEMs read
# --------------------------------------------------------------------------
OCSF_VERSION = "1.3.0"
_OCSF_SEVERITY = {"info": (1, "Informational"), "low": (2, "Low"), "medium": (3, "Medium"), "high": (4, "High"),
                  "critical": (5, "Critical")}


def _ms(ts: str) -> int:
    from datetime import datetime

    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)


def to_ocsf(alerts: list[dict], product_version: str = "") -> list[dict]:
    """Each alert as an OCSF Detection Finding (class 2004): ready for Security Lake or a SIEM."""
    out = []
    for a in alerts:
        sid, sname = _OCSF_SEVERITY.get(a["severity"], (99, a["severity"].title()))
        first, last = _ms(a["first_seen"]), _ms(a["last_seen"])
        finding = {
            "category_uid": 2, "category_name": "Findings",
            "class_uid": 2004, "class_name": "Detection Finding",
            "activity_id": 1, "activity_name": "Create", "type_uid": 200401,
            "severity_id": sid, "severity": sname,
            "status_id": 1, "status": "New",
            "time": first,
            "message": a["summary"],
            "metadata": {"version": OCSF_VERSION, "product": {"name": "Bifröst Muninn", "vendor_name": "Bifröst",
                                                              "version": product_version}},
            "finding_info": {
                "uid": f"{a['detection']}:{(a['event_ids'] or ['?'])[0]}",
                "title": a["title"], "desc": a["summary"],
                "first_seen_time": first, "last_seen_time": last,
                "analytic": {"uid": a["detection"], "name": a["title"], "type_id": 1, "type": "Rule"},
                "attacks": [{"technique": {"uid": a["technique"]}, "tactic": {"name": a["tactic"]}}],
                "related_events": [{"uid": e} for e in a["event_ids"] if e],
            },
            "actor": {"user": {"name": a["identity"],
                               **({"credential_uid": a["access_keys"][0]} if a["access_keys"] else {})}},
            "cloud": {"provider": "AWS", "region": realm.REGION, "account": {"uid": realm.ACCOUNT_ID}},
        }
        if a["source_ips"]:
            finding["src_endpoint"] = {"ip": a["source_ips"][0]}
        out.append(finding)
    return out

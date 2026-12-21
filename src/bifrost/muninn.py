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
import ipaddress
import json
import re
from collections import defaultdict
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from fnmatch import fnmatchcase
from pathlib import Path

from . import realm

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
TACTIC_ORDER = ["Initial Access", "Credential Access", "Discovery", "Privilege Escalation", "Defense Evasion",
                "Execution", "Lateral Movement", "Persistence", "Collection", "Exfiltration", "Impact"]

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
    account: str = ""
    region: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


DETECTIONS: list[Detection] = []


def detection(**meta):
    def register(fn):
        DETECTIONS.append(Detection(check=fn, **meta))
        return fn
    return register


# --------------------------------------------------------------------------
# Whose trail is this? Asgard's by default; `bifrost muninn` takes yours
# --------------------------------------------------------------------------

@dataclass
class Site:
    """What Muninn has to know about an environment before "outside" means anything."""

    networks: list = field(default_factory=lambda: list(realm.INTERNAL_NETWORKS))  # office and VPN egress count too
    accounts: set = field(default_factory=set)      # other accounts you own; the trail's own account always counts
    pipeline: list = field(default_factory=list)    # ARN patterns of the identities that deploy (else: Terraform from inside)
    crown_jewels: set = field(default_factory=lambda: set(realm.CROWN_JEWEL_BUCKETS))

    def inside(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip or "")
        except ValueError:
            return False  # AWS services call as "cloudtrail.amazonaws.com"
        return any(addr.version == n.version and addr in n for n in self.networks)


ASGARD = Site()
SITE: ContextVar[Site | None] = ContextVar("site", default=None)  # set by watch(events, site)


def site() -> Site:
    return SITE.get() or ASGARD


def inside(ip: str) -> bool:
    return site().inside(ip)


def is_ours(account: str, e: dict) -> bool:
    """The account the record belongs to, or another one the site lists."""
    return account == e.get("recipientAccountId", realm.ACCOUNT_ID) or account in site().accounts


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
    """The deploy pipeline is allowed to manage IAM (allow-list it): the identities the site names, else
    Terraform from inside the network (a user agent alone is easy to fake)."""
    named = site().pipeline
    if named:
        u = e.get("userIdentity") or {}
        arns = (u.get("arn") or "", ((u.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn") or "")
        return any(a and fnmatchcase(a, pattern) for a in arns for pattern in named)
    return "Terraform/" in (e.get("userAgent") or "") and inside(e.get("sourceIPAddress", ""))


def _api(e: dict) -> str:
    """The API's name without the version Lambda records (UpdateFunctionCode20150331v2)."""
    return re.sub(r"\d{8}(v\d+)?$", "", e.get("eventName") or "")


# EC2 prefixes its error codes with "Client."; most other services don't
DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"}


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
        if not inside(ip) and seen[k] and ip not in seen[k] and all(inside(x) for x in seen[k]):
            hits.append([e])
        seen[k].add(ip)
    return hits


@detection(id="MUN-02", title="Discovery burst with access denied errors", severity="medium",
           technique="T1580", tactic="Discovery",
           why="Someone probing what a credential can do produces a burst of AccessDenied errors.")
def denied_burst(events):
    by_key = defaultdict(list)
    for e in events:
        if e.get("errorCode") in DENIED and key_of(e):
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
        if (e.get("eventName") == "GetObject" and p.get("bucketName") in site().crown_jewels
                and not e.get("errorCode") and not inside(e.get("sourceIPAddress", ""))):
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
                and p.get("bucketName") in site().crown_jewels and not e.get("errorCode")
                and not inside(e.get("sourceIPAddress", ""))):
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
    CloudTrail shape (ipPermissions.items[].ipRanges.items[].cidrIp), the short
    form for a single rule (cidrIp, fromPort at the top level) and the raw query
    shape (IpPermissions.1.IpRanges.1.CidrIp) the emulator records."""
    rules = []
    perms = (p.get("ipPermissions") or {}).get("items") if isinstance(p.get("ipPermissions"), dict) else None
    if perms:
        for perm in perms:
            cidrs = [r.get("cidrIp") for r in (perm.get("ipRanges") or {}).get("items", [])]
            cidrs += [r.get("cidrIpv6") for r in (perm.get("ipv6Ranges") or {}).get("items", [])]
            rules.append({"from": perm.get("fromPort"), "to": perm.get("toPort"),
                          "protocol": perm.get("ipProtocol"), "cidrs": cidrs})
    elif p.get("cidrIp"):
        rules.append({"from": p.get("fromPort"), "to": p.get("toPort"), "protocol": p.get("ipProtocol"), "cidrs": [p["cidrIp"]]})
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
        if not any(str(c).endswith("/0") for c in r["cidrs"]):  # a /0 is everyone, however it is written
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


INSTANCE_SESSION = re.compile(r"^i-[0-9a-f]{8,17}$", re.I)  # EC2 names an instance role's session after the instance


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
        if u.get("type") == "AssumedRole" and INSTANCE_SESSION.match(session) and _is_ip(ip) and not inside(ip):
            by_key[key_of(e)].append(e)
    return list(by_key.values())


def _is_ip(value: str) -> bool:
    return bool(re.match(r"^[0-9a-fA-F.:]+$", value or "")) and any(c.isdigit() for c in value)


def _policy(doc) -> dict:
    """A policy document, however the service recorded it (an object, or JSON in a string)."""
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return {}
    return doc if isinstance(doc, dict) else {}


def _account_of(principal: str) -> str:
    return principal.split(":")[4] if principal.startswith("arn:") and principal.count(":") >= 5 else principal


def _outside_principals(policy: dict, e: dict) -> list[str]:
    """Principals an Allow statement grants that are outside this account (or everyone)."""
    out = []
    stmts = policy.get("Statement", [])
    for st in stmts if isinstance(stmts, list) else [stmts]:
        if st.get("Effect") != "Allow":
            continue
        pr = st.get("Principal")
        values = [pr] if isinstance(pr, str) else (pr or {}).get("AWS", []) if isinstance(pr, dict) else []
        for v in values if isinstance(values, list) else [values]:
            if v == "*" or not is_ours(_account_of(str(v)), e):
                out.append(str(v))
    return out


PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}


def _listed(value) -> list:
    """CloudTrail records request headers as lists; the emulator as plain values."""
    return value if isinstance(value, list) else [value] if value else []


def _public_acl(p: dict) -> bool:
    """A canned public ACL, or any other spelling of a grant to everyone (x-amz-grant-* headers, a grant list)."""
    return bool(PUBLIC_ACLS & set(_listed(p.get("x-amz-acl")))) \
        or bool(re.search(r"/groups/global/(AllUsers|AuthenticatedUsers)", json.dumps(p)))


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
        exposed = (name == "PutBucketPolicy" and _outside_principals(_policy(p.get("bucketPolicy")), e)) \
            or (name in ("PutBucketAcl", "CreateBucket") and _public_acl(p)) \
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
    return [[e] for e in first.values() if _is_ip(e.get("sourceIPAddress", "")) and not inside(e["sourceIPAddress"])]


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
# Added in v7 for what real recordings showed Muninn didn't recognize (see valkyrie.py)
# --------------------------------------------------------------------------

def _changed(events, *names):
    """Successful calls with one of these names that the pipeline didn't make."""
    return [e for e in events if _api(e) in names and not e.get("errorCode") and not is_pipeline(e)]


def _distinct_bursts(events, targets, minimum: int, window=timedelta(minutes=10)):
    """Per credential: a window in which its calls touch >= minimum different targets."""
    by_key = defaultdict(list)
    for e in events:
        found = targets(e)
        if found:
            by_key[key_of(e) or who(e)].append((e, set(found)))
    hits = []
    for calls in by_key.values():
        calls.sort(key=lambda c: c[0]["eventTime"])
        start, best = 0, []
        for end in range(len(calls)):
            t_end = realm.parse_time(calls[end][0]["eventTime"])
            while realm.parse_time(calls[start][0]["eventTime"]) < t_end - window:
                start += 1
            run = calls[start:end + 1]
            if len(set().union(*(t for _, t in run))) >= minimum and len(run) > len(best):
                best = run
        if best:
            hits.append([e for e, _ in best])
    return hits


def _secrets_read(e: dict) -> list[str]:
    name, p = _api(e), params(e)
    if e.get("errorCode") or is_pipeline(e):
        return []
    if name == "GetSecretValue":
        return [str(p.get("secretId"))]
    if name == "BatchGetSecretValue":
        # a filter takes whatever matches, up to 20 a page: count each page as ten
        return [str(s) for s in p.get("secretIdList") or []] or [f"{e.get('eventID')}#{i}" for i in range(10)]
    if name in ("GetParameter", "GetParameters", "GetParametersByPath") and p.get("withDecryption") is True:
        if name == "GetParametersByPath":
            return [f"{e.get('eventID')}#{i}" for i in range(10)]
        return [str(n) for n in p.get("names") or [p.get("name")]]
    return []


@detection(id="MUN-17", title="Secrets harvested in bulk", severity="high",
           technique="T1555.006", tactic="Credential Access",
           why="An app reads its own few secrets. One credential reading fifteen different ones in ten minutes is "
               "emptying the vault.")
def secrets_harvested(events):
    return _distinct_bursts(events, _secrets_read, 15)


def _instance_secrets(e: dict) -> list[str]:
    p = params(e)
    reads = _api(e) == "GetPasswordData" or (_api(e) == "DescribeInstanceAttribute" and p.get("attribute") == "userData")
    return [str(p.get("instanceId"))] if reads and not e.get("errorCode") and not is_pipeline(e) else []


@detection(id="MUN-18", title="Passwords or start-up scripts read from many instances", severity="high",
           technique="T1552.005", tactic="Credential Access",
           why="Windows passwords and user data often hold credentials. Nobody needs them from five instances at once.")
def instance_secrets(events):
    return _distinct_bursts(events, _instance_secrets, 5)


@detection(id="MUN-19", title="Network logging or threat protection removed", severity="high",
           technique="T1562.008", tactic="Defense Evasion", realtime=True,
           why="CloudTrail isn't the only witness: flow logs, DNS query logs, GuardDuty and Config see what it doesn't, "
               "and a web firewall or an AI guardrail stops what they only record.")
def other_logging_removed(events):
    return [[e] for e in _changed(events, "DeleteFlowLogs", "DeleteResolverQueryLogConfig", "DisassociateResolverQueryLogConfig",
                                  "DeleteDetector", "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DisableSecurityHub",
                                  "DeleteWebACL", "DeleteGuardrail", "DeleteModelInvocationLoggingConfiguration")]


@detection(id="MUN-20", title="Account tried to leave the organization", severity="critical",
           technique="T1562.001", tactic="Defense Evasion",
           why="Outside the organization no SCP applies and no central trail records. Even a denied attempt is an alarm.")
def left_organization(events):
    return [[e] for e in events if _api(e) == "LeaveOrganization"]


BIG_INSTANCES = re.compile(r"^(p|g|gr|trn|inf|dl|vt|f|u|hpc)\d|\.(metal|(1[2-9]|[2-9]\d)xlarge)")


@detection(id="MUN-21", title="GPU or very large instances launched outside the pipeline", severity="high",
           technique="T1496.001", tactic="Impact",
           why="Expensive compute nobody planned is how stolen cloud keys are turned into money. The attempt counts, "
               "because quotas and SCPs often stop the first try.")
def costly_compute(events):
    return [[e] for e in events if _api(e) == "RunInstances" and not is_pipeline(e)
            and BIG_INSTANCES.search(str(params(e).get("instanceType") or ""))]


SHELL_DOCUMENTS = re.compile(r"(^|/)AWS-Run(ShellScript|PowerShellScript|RemoteScript)$")


def _reached(e: dict) -> list[str]:
    name, p = _api(e), params(e)
    if e.get("errorCode") or is_pipeline(e):
        return []
    if name == "SendCommand" and SHELL_DOCUMENTS.search(str(p.get("documentName") or "")):
        ids = [str(i) for i in p.get("instanceIds") or []]
        return ids or [f"{e.get('eventID')}#{i}" for i in range(3)]  # aimed at a tag: a fleet
    if name == "StartSession":
        return [str(p.get("target"))]
    if name in ("SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"):
        return [str(p.get("instanceId"))]
    return []


@detection(id="MUN-22", title="One identity reached into several instances", severity="high",
           technique="T1021.007", tactic="Lateral Movement",
           why="Shell commands, sessions or SSH keys sent to three or more machines within minutes is someone moving "
               "through the fleet, whichever door they use.")
def reached_into_fleet(events):
    return _distinct_bursts(events, _reached, 3)


@detection(id="MUN-23", title="Start-up script of an existing instance replaced", severity="high",
           technique="T1037", tactic="Execution",
           why="New user data runs as root at the next boot: stop, edit, start is code execution without logging in.")
def user_data_replaced(events):
    return [[e] for e in _changed(events, "ModifyInstanceAttribute")
            if "userData" in params(e) or params(e).get("attribute") == "userData"]


def _shared_with(e: dict) -> list[str]:
    """Accounts (or "all") an image, snapshot or disk was just shared with."""
    name, p = _api(e), params(e)
    if name in ("ModifyImageAttribute", "ModifySnapshotAttribute"):
        add = (p.get("launchPermission") or p.get("createVolumePermission") or {}).get("add") or {}
        items = add.get("items") or []
        return [str(i.get("userId") or i.get("groups") or i.get("group") or i.get("organizationArn") or "") for i in items]
    if name in ("ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute"):
        return [str(v) for v in p.get("valuesToAdd") or []] if p.get("attributeName") == "restore" else []
    if name in ("AssociateResourceShare", "CreateResourceShare"):
        return [str(v) for v in p.get("principals") or []]
    return []


@detection(id="MUN-24", title="Snapshot, image or disk shared outside the account", severity="critical",
           technique="T1537", tactic="Exfiltration", realtime=True,
           why="Sharing a disk or database copy with another account moves all of its data in one call, and the copying "
               "happens in their trail, not yours.")
def disk_shared(events):
    names = ("ModifyImageAttribute", "ModifySnapshotAttribute", "ModifyDBSnapshotAttribute", "ModifyDBClusterSnapshotAttribute",
             "AssociateResourceShare", "CreateResourceShare")
    return [[e] for e in _changed(events, *names)
            if any(a and not is_ours(_account_of(a), e) for a in _shared_with(e))]


@detection(id="MUN-25", title="AI model access switched on outside the pipeline", severity="high",
           technique="T1496.004", tactic="Impact",
           why="Accepting a model agreement in an account that never used one is the first step of LLMjacking: running "
               "someone else's chatbot on your bill.")
def model_access(events):
    by_session = defaultdict(list)
    for e in _changed(events, "PutFoundationModelEntitlement", "CreateFoundationModelAgreement", "PutUseCaseForModelAccess"):
        by_session[key_of(e) or who(e)].append(e)
    return list(by_session.values())


@detection(id="MUN-26", title="Console sign-in without MFA", severity="medium",
           technique="T1078.004", tactic="Initial Access",
           why="A password alone opened the console. (Single sign-on enforces MFA upstream, so only IAM users and root count.)")
def console_without_mfa(events):
    return [[e] for e in events
            if _api(e) == "ConsoleLogin" and (e.get("userIdentity") or {}).get("type") in ("IAMUser", "Root")
            and (e.get("responseElements") or {}).get("ConsoleLogin") == "Success"
            and (e.get("additionalEventData") or {}).get("MFAUsed") == "No"]


@detection(id="MUN-27", title="Lambda function opened outside the account", severity="critical",
           technique="T1098", tactic="Persistence", realtime=True,
           why="A resource policy that lets everyone or a stranger's account invoke a function leaves a door open that no "
               "IAM review shows.")
def function_opened(events):
    hits = []
    for e in _changed(events, "AddPermission"):
        p = params(e)
        principal = str(p.get("principal") or "")
        if principal.endswith(".amazonaws.com") or p.get("principalOrgID"):
            continue
        if e.get("eventSource", "").startswith("lambda.") and not is_ours(_account_of(principal), e):
            hits.append([e])
    return hits


@detection(id="MUN-28", title="Function code changed outside the pipeline", severity="high",
           technique="T1648", tactic="Execution",
           why="New code, or a new layer wrapped around the old code, runs with the function's role on its next call.")
def function_code_changed(events):
    return [[e] for e in _changed(events, "UpdateFunctionCode", "UpdateFunctionConfiguration")
            if (_api(e) == "UpdateFunctionCode" and params(e).get("dryRun") is not True) or params(e).get("layers")]


@detection(id="MUN-29", title="A new way in that isn't a key", severity="high",
           technique="T1098.001", tactic="Persistence",
           why="A trust anchor, an identity provider, a federation token or a role that trusts a stranger all hand out "
               "credentials that survive deleting the stolen key.")
def side_door(events):
    names = ("CreateTrustAnchor", "CreateSAMLProvider", "CreateOpenIDConnectProvider", "GetFederationToken")
    hits = [[e] for e in _changed(events, *names)]
    for e in _changed(events, "CreateRole"):
        if _outside_principals(_policy(params(e).get("assumeRolePolicyDocument")), e):
            hits.append([e])
    return hits


@detection(id="MUN-30", title="Someone else's password reset", severity="high",
           technique="T1098", tactic="Privilege Escalation",
           why="Whoever sets a console or database password can sign in with it. People change their own with ChangePassword.")
def password_reset(events):
    return [[e] for e in _changed(events, "UpdateLoginProfile", "ModifyDBInstance", "ModifyDBCluster")
            if _api(e) == "UpdateLoginProfile" or "masterUserPassword" in params(e)]


@detection(id="MUN-31", title="Managed policy rewritten or rolled back outside the pipeline", severity="high",
           technique="T1098.003", tactic="Privilege Escalation",
           why="A new admin version of a policy, or a switch to an old and looser one, changes what everyone attached to "
               "it can do without touching any user or role.")
def policy_version_changed(events):
    return [[e] for e in _changed(events, "CreatePolicyVersion", "SetDefaultPolicyVersion")
            if _api(e) == "SetDefaultPolicyVersion" or _policy_is_admin(params(e).get("policyDocument"))]


@detection(id="MUN-32", title="MFA device removed", severity="medium",
           technique="T1556.006", tactic="Persistence",
           why="Taking MFA off an account leaves a password as the only lock. A new phone explains it, so ask the owner.")
def mfa_removed(events):
    by_key = defaultdict(list)
    for e in _changed(events, "DeactivateMFADevice", "DeleteVirtualMFADevice"):
        by_key[key_of(e) or who(e)].append(e)
    return list(by_key.values())


@detection(id="MUN-33", title="Console password guessing", severity="high",
           technique="T1110", tactic="Credential Access",
           why="Five failed console sign-ins from one address in ten minutes is not one person's typo, whether they try "
               "many names, many passwords or many MFA codes.")
def password_guessing(events):
    by_ip = defaultdict(list)
    for e in events:
        if _api(e) == "ConsoleLogin" and (e.get("responseElements") or {}).get("ConsoleLogin") == "Failure":
            by_ip[e.get("sourceIPAddress")].append(e)
    return [b for evs in by_ip.values() for b in _bursts(evs, timedelta(minutes=10), 5)]


def _empties_bucket(p: dict) -> bool:
    """A lifecycle rule that expires a whole bucket within a week (one scoped to tmp/ is housekeeping)."""
    config = p.get("LifecycleConfiguration") or {}
    rules = config.get("Rule") or config.get("Rules") or []
    for r in rules if isinstance(rules, list) else [rules]:
        scope = r.get("Filter") or r.get("Prefix") or ""
        scope = scope.get("Prefix", "tagged" if scope else "") if isinstance(scope, dict) else scope
        days = (r.get("Expiration") or {}).get("Days")
        if r.get("Status") == "Enabled" and scope in ("", "*") and days is not None and int(days) <= 7:
            return True
    return False


@detection(id="MUN-34", title="Bucket's recovery switched off", severity="high",
           technique="T1490", tactic="Impact",
           why="Suspending versioning, or expiring everything within days, comes before ransomware: it removes the copy "
               "you would have restored from, or lets the trail delete itself.")
def recovery_off(events):
    return [[e] for e in _changed(events, "PutBucketVersioning", "PutBucketLifecycle", "PutBucketLifecycleConfiguration")
            if (params(e).get("VersioningConfiguration") or {}).get("Status") == "Suspended" or _empties_bucket(params(e))]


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
                or params(first).get("groupId") or params(first).get("functionName") or params(first).get("snapshotId") \
                or params(first).get("imageId") or params(first).get("instanceId") or ""
            summary = f"{who(first)} → {', '.join(names)}" + (f" ({len(group)} calls)" if len(group) > 1 else "") \
                + (f" on {target}" if target and len(group) == 1 else "")
            alerts.append(Alert(
                d.id, d.title, d.severity, d.technique, d.tactic,
                first["eventTime"], group[-1]["eventTime"], who(first),
                sorted({key_of(e) for e in group if key_of(e)}),
                sorted({e.get("sourceIPAddress", "") for e in group}),
                summary, [e.get("eventID") for e in group],
                first.get("recipientAccountId", ""), first.get("awsRegion", ""),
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
        # an AWS service's name ("cloudformation.amazonaws.com") is shared by everyone: not a link
        links = [f"key:{k}" for k in a.access_keys] + [f"ip:{ip}" for ip in a.source_ips if _is_ip(ip) and not inside(ip)]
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
    """Read CloudTrail records: .jsonl (one per line), .json / .json.gz ({"Records": [...]}), or a whole
    folder of them, such as a copy of the trail's bucket (AWSLogs/...). A record delivered twice counts once."""
    files = []
    for p in map(Path, paths):
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file() and "CloudTrail-Digest" not in f.parts
                            and f.name.endswith((".json", ".json.gz", ".jsonl")))
        else:
            files.append(p)
    events = []
    for p in files:
        raw = gzip.decompress(p.read_bytes()).decode() if p.suffix == ".gz" else p.read_text(encoding="utf-8")
        if p.suffix == ".jsonl":
            events += [json.loads(line) for line in raw.splitlines() if line.strip()]
        else:
            data = json.loads(raw)
            events += data.get("Records", []) if isinstance(data, dict) else data
    unique = {}
    for n, e in enumerate(events):
        if isinstance(e, dict) and e.get("eventName") and e.get("eventTime"):
            unique.setdefault(e.get("eventID") or n, e)
    return list(unique.values())


def watch(events: list[dict], where: Site | None = None) -> dict:
    token = SITE.set(where)
    try:
        return _watch(events)
    finally:
        SITE.reset(token)


def _watch(events: list[dict]) -> dict:
    notes, detections = [], DETECTIONS
    addresses = [e["sourceIPAddress"] for e in events if _is_ip(e.get("sourceIPAddress", ""))]
    if addresses and not any(inside(ip) for ip in addresses):
        # then "from the internet" is true of everyone and says nothing
        detections = [d for d in DETECTIONS if d.id != "MUN-14"]
        notes.append("MUN-14 (new key used from the internet) skipped: no call in this trail came from your network. "
                     "Name your office or VPN egress with --network to switch it on.")
    alerts = detect(events, detections)
    return {
        "events": len(events),
        "notes": notes,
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
            "cloud": {"provider": "AWS", "region": a.get("region") or realm.REGION, "account": {"uid": a.get("account") or realm.ACCOUNT_ID}},
        }
        if a["source_ips"]:
            finding["src_endpoint"] = {"ip": a["source_ips"][0]}
        out.append(finding)
    return out

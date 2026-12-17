"""Tyr's laws: the one rulebook (policy as code).

Tyr is the Norse god of law. Each law is a small Python function over the
normalized Resource model, tagged with:
  - severity (critical/high/medium/low)
  - the AWS Security Hub (Foundational Security Best Practices) control it maps to
  - the NIST Cybersecurity Framework function it serves
  - why it matters, and how to fix it

Heimdall runs these laws on a Terraform plan; Huginn runs the same laws on the
live account. Equivalent tools in industry: Checkov / tfsec / OPA (plans),
AWS Config / Security Hub / Prowler (live).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .model import UNKNOWN, Resource, allows_on_any_resource, is_full_admin

SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# Permissions that let an identity hand itself more permissions
# (the classic IAM privilege-escalation paths).
PRIVESC_ACTIONS = [
    "iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy",
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:CreateAccessKey",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AddUserToGroup",
    "iam:UpdateAssumeRolePolicy", "iam:PassRole",
]
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
REQUIRED_TAGS = ("owner", "cost-center")
PRIVILEGED_TIERS = {"break-glass"}  # declared, reviewed exceptions


@dataclass
class Law:
    id: str
    title: str
    severity: str
    kinds: tuple
    control: str
    csf: str
    why: str
    fix: str
    live_only: bool = False
    check: object = None


@dataclass
class Finding:
    law: str
    title: str
    severity: str
    control: str
    csf: str
    resource: str
    address: str
    message: str
    fix: str
    source: str

    def to_dict(self) -> dict:
        return asdict(self)


LAWS: list[Law] = []


def law(**meta):
    def register(fn):
        LAWS.append(Law(check=fn, **meta))
        return fn
    return register


def _privileged(r: Resource) -> bool:
    return r.tags.get("access-tier") in PRIVILEGED_TIERS


def _identity_statements(r: Resource):
    """(policy label, statements) for every inline and attached policy."""
    for name, stmts in r.props.get("inline", {}).items():
        yield f"inline policy '{name}'", stmts
    for att in r.props.get("attached", []):
        yield f"managed policy {att['arn']}", att["statements"]


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------

@law(id="TYR-IAM-01", title="No identity may hold full admin (*:*)", severity="critical",
     kinds=("iam_user", "iam_role"), control="IAM.1", csf="Protect",
     why="One leaked credential with *:* is the whole account.",
     fix="Grant only the actions and resources the workload needs; keep admin for a tagged break-glass identity.")
def full_admin(r):
    if _privileged(r):
        return []
    out = []
    for label, stmts in _identity_statements(r):
        if stmts is UNKNOWN:
            return UNKNOWN
        if is_full_admin(stmts):
            out.append(f"{label} allows every action on every resource")
    return out


@law(id="TYR-IAM-02", title="No privilege-escalation permissions on all resources", severity="high",
     kinds=("iam_user", "iam_role"), control="IAM.21", csf="Protect",
     why="Actions like iam:PutUserPolicy on '*' let an identity grant itself admin: the 'mistletoe' Loki looks for.",
     fix="Scope IAM write actions to specific ARNs or IAM paths, or remove them from workload identities.")
def privesc(r):
    if _privileged(r):
        return []
    out = []
    for label, stmts in _identity_statements(r):
        if stmts is UNKNOWN:
            return UNKNOWN
        if is_full_admin(stmts):
            continue  # already reported by TYR-IAM-01
        risky = [a for a in PRIVESC_ACTIONS if allows_on_any_resource(stmts, a)]
        if risky:
            out.append(f"{label} allows {', '.join(risky[:4])}{'…' if len(risky) > 4 else ''} on Resource '*'")
    return out


@law(id="TYR-IAM-03", title="Role trust must name who may assume it", severity="critical",
     kinds=("iam_role",), control="—", csf="Protect",
     why="A GitHub OIDC trust without a 'sub' condition lets ANY GitHub repository assume the role.",
     fix="Pin token.actions.githubusercontent.com:sub to repo:<owner>/<repo>:ref:refs/heads/main (or an environment).")
def broad_trust(r):
    trust = r.props.get("trust")
    if trust is UNKNOWN:
        return UNKNOWN
    out = []
    for st in trust or []:
        if st["Effect"] != "Allow":
            continue
        principal = st["Principal"]
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            out.append("trust policy allows any AWS principal ('*')")
            continue
        federated = principal.get("Federated", "") if isinstance(principal, dict) else ""
        if "token.actions.githubusercontent.com" in str(federated):
            keys = {k.lower() for cond in st["Condition"].values() for k in cond}
            if "token.actions.githubusercontent.com:sub" not in keys:
                out.append("GitHub OIDC trust has no 'sub' condition: any repository on GitHub can assume this role")
    return out


@law(id="TYR-IAM-04", title="Access keys: one active key, rotated within 90 days", severity="medium",
     kinds=("iam_user",), control="IAM.3", csf="Protect", live_only=True,
     why="Old or duplicate long-lived keys are how leaked credentials stay useful.",
     fix="Rotate keys every 90 days, keep one active key, and prefer IAM roles over static keys.")
def access_keys(r):
    keys = r.props.get("access_keys")
    if keys is None:
        return []
    active = [k for k in keys if k["status"] == "Active"]
    out = []
    if len(active) > 1:
        out.append(f"{len(active)} active access keys")
    for k in active:
        if k.get("age_days", 0) > 90:
            out.append(f"key {k['id']} is {k['age_days']} days old")
    return out


@law(id="TYR-IAM-05", title="Workloads use IAM roles, not IAM users with keys", severity="high",
     kinds=("iam_user",), control="CIS 1.18", csf="Protect",
     why="A service account's access key never expires and ends up in config files; a role's credentials rotate by themselves.",
     fix="Run the workload under an IAM role (EC2 instance profile, ECS task role, IRSA) and delete the user.")
def workload_users(r):
    if r.props.get("path", "/").startswith("/service/") or r.tags.get("access-tier") == "workload":
        return ["a workload runs as an IAM user (long-lived access keys)"]
    return []


# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------

@law(id="TYR-S3-01", title="Buckets block all public access", severity="critical",
     kinds=("s3_bucket",), control="S3.8", csf="Protect",
     why="Block Public Access is the seatbelt that stops one bad ACL or policy from publishing data.",
     fix="Add aws_s3_bucket_public_access_block with all four settings true.")
def block_public(r):
    pab = r.props.get("public_access_block")
    if not pab:
        return ["no public access block configured"]
    off = [k for k, v in pab.items() if not v]
    return [f"public access block disabled: {', '.join(off)}"] if off else []


@law(id="TYR-S3-02", title="Bucket policies never allow the public", severity="critical",
     kinds=("s3_bucket",), control="S3.2", csf="Protect",
     why="Principal '*' with Allow and no condition means anyone on the internet.",
     fix="Name specific principals, or add conditions (aws:PrincipalOrgID, aws:SourceVpce).")
def public_policy(r):
    policy = r.props.get("policy")
    if policy is UNKNOWN:
        return UNKNOWN
    out = []
    for st in policy or []:
        p = st["Principal"]
        public = p == "*" or (isinstance(p, dict) and p.get("AWS") == "*")
        if st["Effect"] == "Allow" and public and not st["Condition"]:
            out.append(f"statement '{st['Sid'] or '?'}' allows {', '.join(st['Action'])} to everyone")
    return out


@law(id="TYR-S3-03", title="Buckets are encrypted with a KMS key", severity="high",
     kinds=("s3_bucket",), control="S3.17", csf="Protect",
     why="A customer-managed key adds an access check, key policy and audit trail on every read.",
     fix="Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = aws:kms.")
def kms_encryption(r):
    enc = r.props.get("encryption")
    if enc is UNKNOWN:
        return UNKNOWN
    return [] if enc == "aws:kms" else [f"default encryption is {enc or 'not configured'}, not aws:kms"]


@law(id="TYR-S3-04", title="Confidential buckets keep every version", severity="high",
     kinds=("s3_bucket",), control="S3.14", csf="Recover",
     why="Versioning is what lets Mimir undo ransomware: overwritten objects stay recoverable.",
     fix="Add aws_s3_bucket_versioning with status = Enabled (and consider Object Lock).")
def versioning(r):
    if r.tags.get("data-classification") != "confidential":
        return []
    return [] if r.props.get("versioning") else ["versioning is off on a confidential bucket"]


@law(id="TYR-S3-05", title="Buckets refuse unencrypted (HTTP) requests", severity="medium",
     kinds=("s3_bucket",), control="S3.5", csf="Protect",
     why="Without a TLS-only policy, data can be read or written in clear text.",
     fix="Add a Deny statement on aws:SecureTransport = false.")
def tls_only(r):
    policy = r.props.get("policy")
    if policy is UNKNOWN:
        return UNKNOWN
    for st in policy or []:
        cond = st["Condition"].get("Bool", {})
        if st["Effect"] == "Deny" and str(cond.get("aws:SecureTransport", "")).lower() == "false":
            return []
    return ["no Deny on aws:SecureTransport = false"]


# --------------------------------------------------------------------------
# Logging, keys, network
# --------------------------------------------------------------------------

@law(id="TYR-LOG-01", title="CloudTrail records every region, all the time", severity="critical",
     kinds=("cloudtrail",), control="CloudTrail.1", csf="Detect",
     why="No audit trail means no detection and no investigation.",
     fix="is_multi_region_trail = true, and alert on StopLogging.")
def trail_on(r):
    out = []
    if not r.props.get("multi_region"):
        out.append("trail is single-region")
    if not r.props.get("logging"):
        out.append("trail is NOT logging")
    return out


@law(id="TYR-LOG-02", title="CloudTrail log files are tamper-evident", severity="medium",
     kinds=("cloudtrail",), control="CloudTrail.4", csf="Detect",
     why="Digest files prove the logs weren't edited after the fact (evidence integrity).",
     fix="enable_log_file_validation = true")
def trail_validation(r):
    return [] if r.props.get("log_validation") else ["log file validation is off"]


@law(id="TYR-LOG-03", title="CloudTrail logs are encrypted with KMS", severity="medium",
     kinds=("cloudtrail",), control="CloudTrail.2", csf="Protect",
     why="Audit logs reveal the whole estate; they deserve the same protection as data.",
     fix="Set kms_key_id on the trail.")
def trail_kms(r):
    kms = r.props.get("kms")
    if kms is UNKNOWN:
        return []  # a key is being set; its ARN is just not known before apply
    return [] if kms else ["trail logs are not KMS-encrypted"]


@law(id="TYR-KMS-01", title="KMS keys rotate automatically", severity="medium",
     kinds=("kms_key",), control="KMS.4", csf="Protect",
     why="Rotation limits how much data any one key version protects.",
     fix="enable_key_rotation = true")
def kms_rotation(r):
    return [] if r.props.get("rotation") else ["automatic rotation is off"]


@law(id="TYR-KMS-02", title="KMS keys are not pending deletion", severity="critical",
     kinds=("kms_key",), control="KMS.3", csf="Recover", live_only=True,
     why="Deleting the key makes every object it encrypted unreadable forever (a ransomware lever).",
     fix="CancelKeyDeletion now; restrict kms:ScheduleKeyDeletion with an SCP.")
def kms_not_deleting(r):
    state = r.props.get("state")
    return [] if state in (None, "Enabled") else [f"key state is {state}"]


@law(id="TYR-NET-01", title="No admin ports open to the internet", severity="high",
     kinds=("security_group",), control="EC2.13 / EC2.14", csf="Protect",
     why="SSH/RDP open to 0.0.0.0/0 is scanned and brute-forced within minutes.",
     fix="Restrict to the VPN/VPC CIDR, or use SSM Session Manager and close the port.")
def open_admin_ports(r):
    out = []
    for rule in r.props.get("ingress", []):
        open_to = OPEN_CIDRS.intersection(rule["cidrs"])
        if not open_to:
            continue
        lo, hi = rule["from_port"], rule["to_port"]
        all_ports = rule["protocol"] in ("-1", "all") or (lo in (0, None) and hi in (0, 65535, None))
        for port, svc in ADMIN_PORTS.items():
            if all_ports or (lo is not None and hi is not None and lo <= port <= hi):
                out.append(f"{svc} (port {port}) open to {', '.join(sorted(open_to))}")
    return out


@law(id="TYR-NET-02", title="The default security group allows nothing", severity="medium",
     kinds=("security_group",), control="EC2.2", csf="Protect",
     why="Anything launched without a group lands in the default one; it must be a dead end.",
     fix="Manage it with aws_default_security_group and no rules.")
def default_sg(r):
    if not r.props.get("is_default"):
        return []
    n = len(r.props.get("ingress", [])) + len(r.props.get("egress", []))
    return [f"default security group has {n} rule(s)"] if n else []


@law(id="TYR-NET-03", title="VPCs record flow logs", severity="medium",
     kinds=("vpc",), control="EC2.6", csf="Detect",
     why="Flow logs are the network-level record you need to scope an incident.",
     fix="Add aws_flow_log for the VPC.")
def flow_logs(r):
    return [] if r.props.get("flow_logs") else ["no VPC flow logs"]


# --------------------------------------------------------------------------
# Governance
# --------------------------------------------------------------------------

@law(id="TYR-GOV-01", title="Resources carry owner and cost tags", severity="low",
     kinds=("s3_bucket", "kms_key", "cloudtrail", "vpc", "security_group", "iam_user", "iam_role"),
     control="—", csf="Govern",
     why="Untagged resources have no owner to page and no budget to bill (FinOps).",
     fix="Use provider default_tags for owner/cost-center; set data-classification on buckets.")
def tags(r):
    missing = [t for t in REQUIRED_TAGS if not r.tags.get(t)]
    if r.kind == "s3_bucket" and not r.tags.get("data-classification"):
        missing.append("data-classification")
    return [f"missing tag(s): {', '.join(missing)}"] if missing else []


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def evaluate(resources: list[Resource], live: bool = False) -> dict:
    """Run every applicable law on every resource. Returns findings + a weighted score."""
    findings: list[Finding] = []
    unknown: list[dict] = []
    total = failed = 0
    for r in resources:
        for lw in LAWS:
            if r.kind not in lw.kinds or (lw.live_only and not live):
                continue
            result = lw.check(r)
            weight = SEVERITY_WEIGHT[lw.severity]
            if result is UNKNOWN:
                unknown.append({"law": lw.id, "resource": r.label, "address": r.address})
                continue
            total += weight
            if result:
                failed += weight
                for msg in result:
                    findings.append(Finding(lw.id, lw.title, lw.severity, lw.control, lw.csf,
                                            r.label, r.address, msg, lw.fix, r.source))
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.law, f.resource))
    score = round(100 * (1 - failed / total)) if total else 100
    return {
        "score": score,
        "findings": [f.to_dict() for f in findings],
        "counts": {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER[:4]},
        "not_evaluable": unknown,
        "resources": len(resources),
    }


def catalog() -> list[dict]:
    return [{k: v for k, v in asdict(lw).items() if k != "check"} for lw in LAWS]

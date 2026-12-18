"""One shape for cloud resources, wherever they come from.

Tyr's laws are written once, against this model. Three normalizers feed it:

    terraform plan JSON   -> Resource(source="plan")   (Heimdall, before deploy)
    terraform state JSON  -> Resource(source="state")  (what the code says exists)
    live AWS API calls    -> Resource(source="live")   (Huginn, after deploy)

Same rules on the plan and on the live account means a misconfiguration is
caught before deploy (shift-left), and anything changed by hand later
(drift / ClickOps) is caught by the same rule after deploy.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field

from . import realm

UNKNOWN = object()  # a value Terraform will only know after apply


@dataclass
class Resource:
    kind: str           # s3_bucket | security_group | iam_user | iam_role | cloudtrail | kms_key | vpc
    name: str           # bucket name, group name, user name...
    address: str        # terraform address (plan/state) or ARN/id (live)
    props: dict = field(default_factory=dict)
    tags: dict = field(default_factory=dict)
    source: str = "plan"

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.name}"


# --------------------------------------------------------------------------
# IAM policy helpers
# --------------------------------------------------------------------------

def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_policy(doc):
    """A policy document (JSON string or dict) -> list of normalized statements."""
    if doc is None or doc is UNKNOWN:
        return doc
    if isinstance(doc, str):
        if not doc.strip():
            return None
        doc = json.loads(doc)
    out = []
    for st in _as_list(doc.get("Statement")):
        norm = {
            "Sid": st.get("Sid", ""),
            "Effect": st.get("Effect", "Allow"),
            "Action": [a.lower() for a in _as_list(st.get("Action"))],
            "NotAction": [a.lower() for a in _as_list(st.get("NotAction"))],
            "Resource": _as_list(st.get("Resource")),
            "Principal": st.get("Principal"),
            "Condition": st.get("Condition") or {},
        }
        for rare in ("NotResource", "NotPrincipal"):  # kept only when present
            if st.get(rare):
                norm[rare] = _as_list(st[rare]) if rare == "NotResource" else st[rare]
        out.append(norm)
    return out


def action_allowed(statement: dict, action: str) -> bool:
    action = action.lower()
    if statement["NotAction"]:
        return not any(fnmatch.fnmatchcase(action, p) for p in statement["NotAction"])
    return any(fnmatch.fnmatchcase(action, p) for p in statement["Action"])


def allows_on_any_resource(statements, action: str) -> bool:
    """Is `action` allowed with Resource "*" (and no condition narrowing it)?"""
    for st in statements or []:
        if st["Effect"] != "Allow" or st["Condition"]:
            continue
        if "*" in st["Resource"] and action_allowed(st, action):
            return True
    return False


def is_full_admin(statements) -> bool:
    return any(
        st["Effect"] == "Allow" and "*" in st["Action"] and "*" in st["Resource"] and not st["Condition"]
        for st in statements or []
    )


# Well-known AWS managed policies (their documents aren't in Terraform plans).
AWS_MANAGED = {
    "AdministratorAccess": [{"Sid": "", "Effect": "Allow", "Action": ["*"], "NotAction": [], "Resource": ["*"], "Principal": None, "Condition": {}}],
    "IAMFullAccess": [{"Sid": "", "Effect": "Allow", "Action": ["iam:*"], "NotAction": [], "Resource": ["*"], "Principal": None, "Condition": {}}],
}


def managed_policy_statements(arn: str):
    if arn and arn.startswith("arn:aws:iam::aws:policy/"):
        return AWS_MANAGED.get(arn.rsplit("/", 1)[-1], [])
    return None


# --------------------------------------------------------------------------
# Terraform plan / state -> Resources
# --------------------------------------------------------------------------

def _strip_index(addr: str) -> str:
    return addr.split("[", 1)[0]


class _TfIndex:
    def __init__(self, items: list[dict], refs: dict[str, dict]):
        self.items = items            # [{"address","type","values"}]
        self.refs = refs              # address -> {attr: [referenced addresses]}
        self.by_addr = {i["address"]: i for i in items}

    def of_type(self, *types):
        return [i for i in self.items if i["type"] in types]

    def parent(self, child: dict, attr: str, parent_type: str, match_attr: str):
        """Find the resource `child.attr` points at: by config reference, else by value."""
        for ref in self.refs.get(_strip_index(child["address"]), {}).get(attr, []):
            if ref.startswith(parent_type + "."):
                target = ".".join(ref.split(".")[:2])
                for i in self.items:
                    if _strip_index(i["address"]) == target:
                        return i
        value = child["values"].get(attr)
        if value is None:
            return None
        for i in self.of_type(parent_type):
            if i["values"].get(match_attr) == value:
                return i
        return None


def _v(values: dict, key: str, unknown: dict | None = None):
    if unknown and unknown.get(key) is True:
        return UNKNOWN
    return values.get(key)


def _plan_items(plan: dict) -> tuple[list[dict], dict]:
    items = []
    for rc in plan.get("resource_changes", []):
        if rc.get("mode") != "managed" or rc["change"]["actions"] == ["delete"]:
            continue
        after = rc["change"].get("after") or {}
        unknown = rc["change"].get("after_unknown") or {}
        items.append({"address": rc["address"], "type": rc["type"], "values": after, "unknown": unknown})
    refs: dict[str, dict] = {}

    def walk(module: dict, prefix: str = ""):
        for r in module.get("resources", []):
            exprs = r.get("expressions", {})
            refs[prefix + r["address"]] = {k: v.get("references", []) for k, v in exprs.items() if isinstance(v, dict)}
        for name, call in module.get("module_calls", {}).items():
            walk(call.get("module", {}), f"{prefix}module.{name}.")

    walk(plan.get("configuration", {}).get("root_module", {}))
    return items, refs


def _state_items(state: dict) -> tuple[list[dict], dict]:
    items = []

    def walk(module: dict):
        for r in module.get("resources", []):
            if r.get("mode") == "managed":
                items.append({"address": r["address"], "type": r["type"], "values": r.get("values") or {}, "unknown": {}})
        for child in module.get("child_modules", []):
            walk(child)

    walk(state.get("values", {}).get("root_module", {}))
    return items, {}


# Terraform resources that run code as a role: (type, the attribute naming the role, Frigg's workload kind)
WORKLOADS = [
    ("aws_lambda_function", "role", "lambda:function"),
    ("aws_codebuild_project", "service_role", "codebuild:project"),
    ("aws_glue_dev_endpoint", "role_arn", "glue:devendpoint"),
    ("aws_sagemaker_notebook_instance", "role_arn", "sagemaker:notebook"),
    ("aws_cloudformation_stack", "iam_role_arn", "cloudformation:stack"),
    ("aws_sfn_state_machine", "role_arn", "states:statemachine"),
]


def from_plan(plan: dict) -> list[Resource]:
    items, refs = _plan_items(plan)
    return _build(_TfIndex(items, refs), "plan")


def from_state(state: dict) -> list[Resource]:
    items, refs = _state_items(state)
    return _build(_TfIndex(items, refs), "state")


def _first(block):
    if isinstance(block, list):
        return block[0] if block else {}
    return block or {}


def _sg_rules(rules) -> list[dict]:
    out = []
    for r in rules or []:
        out.append({
            "from_port": r.get("from_port"), "to_port": r.get("to_port"),
            "protocol": str(r.get("protocol") or r.get("ip_protocol")),
            "cidrs": sorted(_as_list(r.get("cidr_blocks")) + _as_list(r.get("ipv6_cidr_blocks"))
                            + _as_list(r.get("cidr_ipv4")) + _as_list(r.get("cidr_ipv6"))),
        })
    return out


def _boundary(ix: _TfIndex, arn):
    """The statements of the managed policy a role uses as its permissions boundary."""
    if not arn:
        return None
    stmts = managed_policy_statements(arn)
    if stmts is not None:
        return stmts
    path_name = arn.split(":policy", 1)[-1]  # "/asgard/asgard-workload-boundary"
    for p in ix.of_type("aws_iam_policy"):
        v = p["values"]
        if v.get("arn") == arn or f"{v.get('path') or '/'}{v.get('name')}" == path_name:
            return parse_policy(_v(v, "policy", p["unknown"]))
    return UNKNOWN


def _build(ix: _TfIndex, source: str) -> list[Resource]:
    res: list[Resource] = []
    by_item: dict[str, Resource] = {}

    def add(item, kind, name, props):
        tags = item["values"].get("tags_all") or item["values"].get("tags") or {}
        r = Resource(kind, name, item["address"], props, dict(tags), source)
        res.append(r)
        by_item[item["address"]] = r
        return r

    # --- S3 buckets and their (separate, since AWS provider v4) settings ---
    for b in ix.of_type("aws_s3_bucket"):
        add(b, "s3_bucket", b["values"].get("bucket") or _strip_index(b["address"]),
            {"public_access_block": None, "versioning": False, "encryption": None, "policy": None})
    for sub in ix.of_type("aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning",
                          "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_policy"):
        parent = ix.parent(sub, "bucket", "aws_s3_bucket", "bucket")
        if not parent or parent["address"] not in by_item:
            continue
        p, v = by_item[parent["address"]].props, sub["values"]
        if sub["type"] == "aws_s3_bucket_public_access_block":
            p["public_access_block"] = {k: bool(v.get(k)) for k in
                                        ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")}
        elif sub["type"] == "aws_s3_bucket_versioning":
            p["versioning"] = _first(v.get("versioning_configuration")).get("status") == "Enabled"
        elif sub["type"] == "aws_s3_bucket_server_side_encryption_configuration":
            default = _first(_first(v.get("rule")).get("apply_server_side_encryption_by_default"))
            p["encryption"] = default.get("sse_algorithm") or (UNKNOWN if sub["unknown"].get("rule") else None)
        elif sub["type"] == "aws_s3_bucket_policy":
            p["policy"] = parse_policy(_v(v, "policy", sub["unknown"]))

    # --- VPCs and flow logs ---
    for vpc in ix.of_type("aws_vpc"):
        add(vpc, "vpc", (vpc["values"].get("tags_all") or {}).get("Name") or _strip_index(vpc["address"]),
            {"flow_logs": False, "cidr": vpc["values"].get("cidr_block")})
    for fl in ix.of_type("aws_flow_log"):
        parent = ix.parent(fl, "vpc_id", "aws_vpc", "id")
        if parent and parent["address"] in by_item:
            by_item[parent["address"]].props["flow_logs"] = True

    # --- Security groups (inline rules + separate rule resources) ---
    for sg in ix.of_type("aws_security_group", "aws_default_security_group"):
        v = sg["values"]
        add(sg, "security_group", "default" if sg["type"] == "aws_default_security_group" else (v.get("name") or _strip_index(sg["address"])),
            {"ingress": _sg_rules(v.get("ingress")), "egress": _sg_rules(v.get("egress")),
             "is_default": sg["type"] == "aws_default_security_group"})
    for rule in ix.of_type("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        if rule["type"] == "aws_security_group_rule" and rule["values"].get("type") != "ingress":
            continue
        parent = (ix.parent(rule, "security_group_id", "aws_security_group", "id")
                  or ix.parent(rule, "security_group_id", "aws_default_security_group", "id"))
        if parent and parent["address"] in by_item:
            by_item[parent["address"]].props["ingress"].extend(_sg_rules([rule["values"]]))

    # --- IAM ---
    policies = {p["address"]: p for p in ix.of_type("aws_iam_policy")}
    for u in ix.of_type("aws_iam_user"):
        add(u, "iam_user", u["values"].get("name"), {"path": u["values"].get("path", "/"), "inline": {}, "attached": [], "access_keys": None})
    for r in ix.of_type("aws_iam_role"):
        add(r, "iam_role", r["values"].get("name"), {
            "path": r["values"].get("path", "/"), "inline": {}, "attached": [],
            "trust": parse_policy(_v(r["values"], "assume_role_policy", r["unknown"])),
            "boundary_arn": r["values"].get("permissions_boundary"),
            "boundary": _boundary(ix, r["values"].get("permissions_boundary")),
        })
    for kind, ptype, attr in (("aws_iam_user_policy", "aws_iam_user", "user"), ("aws_iam_role_policy", "aws_iam_role", "role")):
        for pol in ix.of_type(kind):
            parent = ix.parent(pol, attr, ptype, "name") or ix.parent(pol, attr, ptype, "id")
            if parent and parent["address"] in by_item:
                name = pol["values"].get("name") or _strip_index(pol["address"])
                by_item[parent["address"]].props["inline"][name] = parse_policy(_v(pol["values"], "policy", pol["unknown"]))
    for kind, ptype, attr in (("aws_iam_user_policy_attachment", "aws_iam_user", "user"), ("aws_iam_role_policy_attachment", "aws_iam_role", "role")):
        for att in ix.of_type(kind):
            parent = ix.parent(att, attr, ptype, "name") or ix.parent(att, attr, ptype, "id")
            if not parent or parent["address"] not in by_item:
                continue
            arn = att["values"].get("policy_arn")
            stmts = managed_policy_statements(arn) if arn else None
            if stmts is None:
                target = ix.parent(att, "policy_arn", "aws_iam_policy", "arn")
                if target and target["address"] in policies:
                    stmts = parse_policy(_v(target["values"], "policy", target["unknown"]))
                    arn = arn or f"(new) {target['values'].get('name')}"
            by_item[parent["address"]].props["attached"].append({"arn": arn, "statements": stmts})

    # --- IAM groups: a user's group policies apply to it ---
    for g in ix.of_type("aws_iam_group"):
        add(g, "iam_group", g["values"].get("name"), {"path": g["values"].get("path", "/"), "inline": {}, "attached": []})
    for pol in ix.of_type("aws_iam_group_policy"):
        parent = ix.parent(pol, "group", "aws_iam_group", "name")
        if parent and parent["address"] in by_item:
            name = pol["values"].get("name") or _strip_index(pol["address"])
            by_item[parent["address"]].props["inline"][name] = parse_policy(_v(pol["values"], "policy", pol["unknown"]))
    for att in ix.of_type("aws_iam_group_policy_attachment"):
        parent = ix.parent(att, "group", "aws_iam_group", "name")
        if parent and parent["address"] in by_item:
            arn = att["values"].get("policy_arn")
            stmts = managed_policy_statements(arn) if arn else None
            if stmts is None:
                target = ix.parent(att, "policy_arn", "aws_iam_policy", "arn")
                if target and target["address"] in policies:
                    stmts = parse_policy(_v(target["values"], "policy", target["unknown"]))
                    arn = arn or f"(new) {target['values'].get('name')}"
            by_item[parent["address"]].props["attached"].append({"arn": arn, "statements": stmts})
    users = {r.name: r for r in res if r.kind == "iam_user"}
    for m in ix.of_type("aws_iam_user_group_membership"):
        u = users.get(m["values"].get("user"))
        if u:
            u.props.setdefault("groups", []).extend(x for x in m["values"].get("groups") or [] if isinstance(x, str))
    for m in ix.of_type("aws_iam_group_membership"):
        for name in m["values"].get("users") or []:
            if name in users:
                users[name].props.setdefault("groups", []).append(m["values"].get("group"))

    # --- Workloads that run as a role (Frigg: taking one over is taking over its role) ---
    roles = {r["address"]: r for r in ix.of_type("aws_iam_role")}

    def role_arn(item: dict, attr: str) -> str | None:
        target = ix.parent(item, attr, "aws_iam_role", "arn")
        if target and target["address"] in roles:
            v = target["values"]
            return f"arn:aws:iam::{realm.ACCOUNT_ID}:role{v.get('path') or '/'}{v.get('name')}"
        value = item["values"].get(attr)
        return value if isinstance(value, str) and value.startswith("arn:") else None

    for tf_type, attr, kind in WORKLOADS:
        for w in ix.of_type(tf_type):
            arn = role_arn(w, attr)
            if arn:
                add(w, "workload", w["values"].get("function_name") or w["values"].get("name") or _strip_index(w["address"]),
                    {"type": kind, "role": arn})
    for inst in ix.of_type("aws_instance"):
        profile = ix.parent(inst, "iam_instance_profile", "aws_iam_instance_profile", "name")
        arn = role_arn(profile, "role") if profile else None
        if not arn and profile:
            target = ix.parent(profile, "role", "aws_iam_role", "name")
            if target:
                v = target["values"]
                arn = f"arn:aws:iam::{realm.ACCOUNT_ID}:role{v.get('path') or '/'}{v.get('name')}"
        if arn:
            add(inst, "workload", (inst["values"].get("tags") or {}).get("Name") or _strip_index(inst["address"]),
                {"type": "ec2:instance", "role": arn})

    # --- Logging and keys ---
    for t in ix.of_type("aws_cloudtrail"):
        v = t["values"]
        add(t, "cloudtrail", v.get("name"), {
            "multi_region": bool(v.get("is_multi_region_trail")),
            "log_validation": bool(v.get("enable_log_file_validation")),
            "kms": v.get("kms_key_id") or (UNKNOWN if t["unknown"].get("kms_key_id") else None),
            "logging": v.get("enable_logging", True) is not False,
        })
    for k in ix.of_type("aws_kms_key"):
        v = k["values"]
        add(k, "kms_key", (v.get("tags_all") or {}).get("Name") or _strip_index(k["address"]),
            {"rotation": bool(v.get("enable_key_rotation")), "state": "Enabled", "key_id": v.get("key_id")})
    return res

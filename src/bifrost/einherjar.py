"""Einherjar: Frigg against someone else's answer key.

In the myth, the einherjar are Odin's chosen warriors, who fight every day in
Valhalla so they are ready on the last one. Here, every CI run throws the whole
of pathfinding.cloud (Datadog's open library of AWS IAM privilege-escalation
paths, vendored at a pinned commit) at Frigg:

  positive   for each path, a tiny account built from the catalogue entry: an
             attacker with exactly the permissions it lists, and whatever its
             prerequisites describe (an admin role that trusts the service the
             entry names, a workload already running as admin, a group, a second
             key on the target user). Frigg must find the way from the attacker
             to admin.
  negative   the same account with one thing taken away: a required permission
             removed, the same permission denied by an SCP, or iam:PassRole
             limited to a different service. Frigg must NOT report admin. A twin
             that still holds every permission of another catalogue path is
             skipped, because finding a path there would be right.

The account builder reads the catalogue; Frigg never does. Frigg's techniques
are its own tables, written against AWS's documentation, so a missed path is a
real gap and a flagged twin is a real false positive.

Limits: this tests the analysis on generated accounts, not exploitation in a live
AWS account (that's what pathfinding-labs deploys), and a prerequisite the
catalogue states in prose is only modelled if the builder knows its shape.
"""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources as pkg

from . import frigg, realm
from .model import Resource

ACCOUNT = realm.ACCOUNT_ID
ADMIN_POLICY = {"arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                "statements": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
HARMLESS = [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]
ACTOR = "einherjar-attacker"

USER_TARGET = {"iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:PutUserPolicy",
               "iam:AttachUserPolicy"}
MODIFY = {"iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:CreatePolicyVersion"}
GROUP_SELF = {"iam:AttachGroupPolicy", "iam:PutGroupPolicy"}

# The resource an existing-workload path takes over, as the catalogue's prerequisites describe it.
# This is the shape of the account, not the technique: Frigg has its own table of what takes over each one.
WORKLOAD_OF = {
    "apprunner-002": "apprunner:service", "batch-002": "batch:job-definition",
    "bedrock-002": "bedrock-agentcore:code-interpreter", "bedrock-004": "bedrock-agentcore:runtime",
    "bedrock-007": "bedrock-agentcore:browser", "bedrock-008": "bedrock-agentcore:runtime",
    "cloudformation-002": "cloudformation:stack", "cloudformation-005": "cloudformation:stack",
    "codebuild-002": "codebuild:project", "codebuild-003": "codebuild:project",
    "codedeploy-001": "codedeploy:deployment-group", "ec2instanceconnect-003": "ec2:instance",
    "ec2-002": "ec2:instance", "ec2-005": "ec2:launch-template", "ecs-006": "ecs:task",
    "glue-002": "glue:devendpoint", "lambda-003": "lambda:function", "lambda-004": "lambda:function",
    "lambda-005": "lambda:function", "sagemaker-004": "sagemaker:notebook", "sagemaker-005": "sagemaker:notebook",
    "ssm-001": "ec2:instance", "ssm-002": "ec2:instance", "stepfunctions-002": "states:statemachine",
}
_TRUSTS = re.compile(r"trusts\s+`?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.amazonaws\.com)")


@cache
def catalogue() -> dict:
    return json.loads(pkg.files("bifrost").joinpath("data/pathfinding-aws.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Building an account from a catalogue entry
# --------------------------------------------------------------------------

def _arn(kind: str, name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:{kind}/{name}"


def _allow(actions: list[str], condition: dict | None = None) -> list[dict]:
    st = {"Effect": "Allow", "Action": sorted(actions), "Resource": "*"}
    if condition:
        st["Condition"] = condition
    return [st] if actions else []


def _user(name: str, inline: list | None = None, attached: list | None = None, keys: int = 1,
          login: bool | None = None, groups: list[str] | None = None) -> Resource:
    return Resource("iam_user", name, _arn("user", name), {
        "path": "/", "inline": {"access": inline} if inline else {}, "attached": attached or [],
        "access_keys": [{"status": "Active"}] * keys, "login_profile": login, "groups": groups or []}, source="einherjar")


def _role(name: str, trust: list, inline: list | None = None, attached: list | None = None) -> Resource:
    return Resource("iam_role", name, _arn("role", name), {
        "path": "/", "inline": {"access": inline} if inline else {}, "attached": attached or [],
        "trust": trust, "boundary": None, "boundary_arn": None}, source="einherjar")


def _trust_service(svc: str) -> list:
    if svc.startswith("cognito-identity"):
        return [{"Effect": "Allow", "Principal": {"Federated": svc}, "Action": "sts:AssumeRoleWithWebIdentity"}]
    return [{"Effect": "Allow", "Principal": {"Service": svc}, "Action": "sts:AssumeRole"}]


def _trust_account() -> list:
    return [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "sts:AssumeRole"}]


def service_of(path: dict) -> str | None:
    """The service principal the catalogue says the passed role must trust. A path that doesn't say
    (cloudformation-004) takes it from a sibling of the same service that does."""
    for text in path["prerequisites"]:
        m = _TRUSTS.search(text)
        if m:
            return m.group(1)
    prefix = path["id"].rsplit("-", 1)[0]
    for other in catalogue()["paths"]:
        if other["id"] != path["id"] and other["id"].rsplit("-", 1)[0] == prefix:
            found = next((m.group(1) for x in other["prerequisites"] if (m := _TRUSTS.search(x))), None)
            if found:
                return found
    return None


def build(path: dict, perms: list[str], passrole_condition: dict | None = None, scoped: bool = False,
          trust: str | None = None) -> tuple[list[Resource], str] | None:
    """The account for one catalogue path, with the attacker granted `perms` (the path's own setup
    is always built from its full required list, so a twin differs only in what the attacker holds).
    scoped: grants written the least-privilege way (this account's ARNs, the one role), not '*'.
    trust: make the admin role trust this service instead of the one the catalogue names."""
    req = set(path["required"])
    grant = [p for p in perms if p != "iam:PassRole"]
    where = f"arn:aws:*:*:{ACCOUNT}:*" if scoped else "*"
    stmts = [{**st, "Resource": where} for st in _allow(grant)]
    if "iam:PassRole" in perms:
        stmts += [{**st, "Resource": _arn("role", "admin-role") if scoped else "*"}
                  for st in _allow(["iam:PassRole"], passrole_condition)]
    cat = path["category"]

    if cat == "self-escalation":
        if req & {"iam:PutRolePolicy", "iam:AttachRolePolicy"}:
            return [_role(ACTOR, _trust_service("ec2.amazonaws.com"), stmts)], ACTOR
        if "iam:CreatePolicyVersion" in req:
            managed = {"arn": f"arn:aws:iam::{ACCOUNT}:policy/{ACTOR}-managed", "statements": stmts}
            return [_user(ACTOR, attached=[managed])], ACTOR
        if req & GROUP_SELF:
            group = Resource("iam_group", f"{ACTOR}-group", f"arn:aws:iam::{ACCOUNT}:group/{ACTOR}-group",
                             {"inline": {}, "attached": []}, source="einherjar")
            return [_user(ACTOR, stmts, groups=[group.name]), group], ACTOR
        if "iam:AddUserToGroup" in req:
            admins = Resource("iam_group", "admins", f"arn:aws:iam::{ACCOUNT}:group/admins",
                              {"inline": {}, "attached": [ADMIN_POLICY]}, source="einherjar")
            return [_user(ACTOR, stmts), admins], ACTOR
        return [_user(ACTOR, stmts)], ACTOR

    if cat == "principal-access":
        admin_target = not (req & MODIFY)
        policy = {"attached": [ADMIN_POLICY]} if admin_target else {"inline": HARMLESS}
        if "iam:CreatePolicyVersion" in req:
            policy = {"attached": [{"arn": f"arn:aws:iam::{ACCOUNT}:policy/target-managed", "statements": HARMLESS}]}
        if req & USER_TARGET:
            target = _user("target-user", keys=2 if "iam:DeleteAccessKey" in req else 1,
                           login=True if "iam:UpdateLoginProfile" in req else False if "iam:CreateLoginProfile" in req else None,
                           **policy)
        else:
            trust = _trust_account() if "sts:AssumeRole" in req else _trust_service("ec2.amazonaws.com")
            target = _role("target-role", trust, **policy)
        return [_user(ACTOR, stmts), target], ACTOR

    if "iam:PassRole" in req:
        svc = trust or service_of(path)
        if not svc:
            return None
        return [_user(ACTOR, stmts), _role("admin-role", _trust_service(svc), attached=[ADMIN_POLICY])], ACTOR

    kind = WORKLOAD_OF.get(path["id"])
    if not kind:
        return None
    role = _role("admin-role", _trust_service(service_of(path) or "ec2.amazonaws.com"), attached=[ADMIN_POLICY])
    workload = Resource("workload", f"{kind.split(':')[1]}-1",
                        f"arn:aws:{kind.split(':')[0]}:{realm.REGION}:{ACCOUNT}:{kind.split(':')[1]}/target",
                        {"type": kind, "role": role.address}, source="einherjar")
    return [_user(ACTOR, stmts), role, workload], ACTOR


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def reaches_admin(resources: list[Resource], actor: str, scps: list | None = None) -> dict | None:
    """Frigg's shortest path from the attacker to admin, or None."""
    report = frigg.analyze(resources, sinks=[], scps=scps)
    return next((p for p in report["paths"] if p["start"] == actor and p["sink"] == "admin"), None)


def _contains_other(perms: set[str], path: dict, paths: list[dict]) -> str | None:
    """Another catalogue path whose whole permission set the twin still holds (the attacker's grants are
    on every resource, so e.g. iam:AttachUserPolicy left over from iam-015 is iam-008 on itself)."""
    return next((o["id"] for o in paths if o["id"] != path["id"] and o["required"] and set(o["required"]) <= perms), None)


def negatives(path: dict, paths: list[dict]) -> list[dict]:
    out = []
    for perm in path["required"]:
        rest = [p for p in path["required"] if p != perm]
        if _contains_other(set(rest), path, paths) or not rest:
            continue
        out.append({"kind": "missing", "what": f"without {perm}", "perms": rest})
        out.append({"kind": "scp", "what": f"{perm} denied by an SCP", "perms": path["required"],
                    "scps": [("deny", [{"Effect": "Deny", "Action": perm, "Resource": "*"}])]})
    if "iam:PassRole" in path["required"] and service_of(path):
        other = "states.amazonaws.com" if service_of(path) != "states.amazonaws.com" else "lambda.amazonaws.com"
        out.append({"kind": "passrole-scoped", "what": f"iam:PassRole only to {other}", "perms": path["required"],
                    "condition": {"StringEquals": {"iam:PassedToService": other}}})
        stranger = "airflow.amazonaws.com"  # a service none of these paths launch
        out.append({"kind": "wrong-trust", "what": f"the admin role trusts {stranger} instead", "perms": path["required"],
                    "trust": stranger})
    return out


def run() -> dict:
    cat = catalogue()
    paths = cat["paths"]
    rows = []
    for path in paths:
        built = build(path, path["required"])
        if built is None:
            rows.append({**_meta(path), "status": "not modelled", "detail": "the account builder doesn't know this shape",
                         "negatives": []})
            continue
        found = reaches_admin(*built)
        scoped = reaches_admin(*build(path, path["required"], scoped=True))
        row = {**_meta(path), "status": "found" if found else "missed",
               "detail": found["summary"] if found else "no path from the attacker to admin",
               "hops": [h["via"] for h in found["hops"]] if found else [],
               "scoped": bool(scoped)}
        checks = []
        for neg in negatives(path, paths):
            account = build(path, neg["perms"], neg.get("condition"), trust=neg.get("trust"))
            hit = reaches_admin(*account, scps=neg.get("scps"))
            checks.append({"kind": neg["kind"], "what": neg["what"], "flagged": bool(hit),
                           "detail": hit["summary"] if hit else ""})
        row["negatives"] = checks
        rows.append(row)
    modelled = [r for r in rows if r["status"] != "not modelled"]
    negs = [n for r in rows for n in r["negatives"]]
    by_cat = {}
    for r in rows:
        c = by_cat.setdefault(r["category"], {"paths": 0, "found": 0})
        c["paths"] += 1
        c["found"] += r["status"] == "found"
    return {
        "generated": realm.iso(),
        "catalogue": {k: cat[k] for k in ("source", "commit", "license", "retrieved")},
        "summary": {
            "paths": len(rows), "modelled": len(modelled), "found": sum(r["status"] == "found" for r in rows),
            "found_scoped": sum(bool(r.get("scoped")) for r in rows),
            "negatives": len(negs), "false_positives": sum(n["flagged"] for n in negs),
        },
        "by_category": by_cat,
        "paths": rows,
    }


def _meta(path: dict) -> dict:
    return {"id": path["id"], "name": path["name"], "category": path["category"]}


def to_markdown(result: dict) -> str:
    s = result["summary"]
    lines = [f"## Einherjar: Frigg against pathfinding.cloud ({result['catalogue']['commit'][:7]})", "",
             f"**{s['found']}/{s['paths']}** catalogued AWS escalation paths found "
             f"({s['found_scoped']} with least-privilege-scoped grants) · "
             f"**{s['false_positives']}** false positives in {s['negatives']} negative twins", "",
             "| Category | Found |", "|---|---:|"]
    lines += [f"| {c} | {v['found']}/{v['paths']} |" for c, v in sorted(result["by_category"].items())]
    lines += ["", "| Path | Permissions | Frigg | Twins |", "|---|---|---|---|"]
    for r in result["paths"]:
        bad = [n["what"] for n in r["negatives"] if n["flagged"]]
        twins = f"{len(r['negatives']) - len(bad)}/{len(r['negatives'])} clean" + (f" · flagged: {'; '.join(bad)}" if bad else "")
        mark = {"found": "✔ found", "missed": "✘ missed", "not modelled": "· not modelled"}[r["status"]]
        lines.append(f"| {r['id']} | {r['name'].replace('|', '/')} | {mark} | {twins if r['negatives'] else '—'} |")
    return "\n".join(lines) + "\n"

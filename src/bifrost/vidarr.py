"""Víðarr: least privilege, proved by replay.

In the myth, Víðarr's shoe is made of every scrap of leather people trimmed from
their own shoes; with it he holds the wolf's jaw open. Here he trims an identity's
policy down to what it actually used, then proves the cut is safe on the same
recording, the way Gleipnir proves a guardrail before rollout:

  - every call the identity made legitimately is replayed through Forseti against
    the new policy: the cut must break none of them
  - every permission it was granted but never used is listed (the "unused access"
    a cloud provider charges to find)
  - Frigg re-walks the IAM graph with the new policy: which attack paths close

An identity with no legitimate use at all in the window gets the plainest advice:
disable it.
"""

from __future__ import annotations

import copy
import fnmatch
from collections import defaultdict

from . import forseti, frigg, gleipnir
from .model import Resource

# Actions that take no resource ARN in IAM: the policy must say Resource "*" for them
NO_RESOURCE = ("sts:getcalleridentity", "s3:listallmybuckets", "iam:listusers", "iam:listroles", "iam:listpolicies",
               "ec2:describe", "events:listrules", "sns:listtopics", "kms:listkeys", "cloudtrail:describetrails")


def _caller(e: dict) -> str:
    ident = e.get("userIdentity") or {}
    return ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn") or ident.get("arn", "")


def usage(events: list[dict], principal_arn: str) -> list[forseti.Request]:
    """The calls this identity made that AWS allowed (an AccessDenied isn't a permission it used)."""
    out = []
    for e in events:
        if _caller(e) != principal_arn or e.get("errorCode"):
            continue
        req = gleipnir.to_request(e)
        if req is not None:
            out.append(req)
    return out


def _resources(action: str, arns: set[str]) -> list[str]:
    a = action.lower()
    if "*" in arns or a.startswith(NO_RESOURCE):
        return ["*"]
    objects = defaultdict(set)
    rest = set()
    for arn in arns:
        if arn.startswith("arn:aws:s3:::") and "/" in arn:
            bucket, key = arn[len("arn:aws:s3:::"):].split("/", 1)
            prefix = key.rsplit("/", 1)[0] + "/" if "/" in key else ""
            objects[(bucket, prefix)].add(arn)
        else:
            rest.add(arn)
    for (bucket, prefix), keys in objects.items():
        # many objects under one prefix: grant the prefix, not every key one by one
        rest |= {f"arn:aws:s3:::{bucket}/{prefix}*"} if len(keys) > 1 else keys
    return sorted(rest)


def minimal_policy(requests: list[forseti.Request]) -> dict:
    """One statement per set of resources, actions sorted: small enough to read in review."""
    by_action: dict[str, set[str]] = defaultdict(set)
    for r in requests:
        if r.action.lower() in forseti.UNDENIABLE:
            continue
        by_action[r.action].add(r.resource or "*")
    grouped: dict[tuple[str, ...], list[str]] = defaultdict(list)
    for action, arns in by_action.items():
        grouped[tuple(_resources(action, arns))].append(action)
    statements = [{"Sid": f"Used{i}", "Effect": "Allow", "Action": sorted(actions), "Resource": list(res)}
                  for i, (res, actions) in enumerate(sorted(grouped.items(), key=lambda kv: sorted(kv[1])), start=1)]
    return {"Version": "2012-10-17", "Statement": statements}


def _granted(policies: list) -> list[str]:
    out = []
    for _, doc in policies:
        for st in forseti.statements(doc):
            if st.get("Effect") == "Allow":
                out += [a for a in forseti._as_list(st.get("Action"))]
    return sorted(set(out))


def _with_policy(resources: list[Resource], name: str, policy: dict | None) -> list[Resource]:
    out = []
    for r in resources:
        if r.kind in ("iam_user", "iam_role") and r.name == name:
            r = copy.deepcopy(r)
            r.props["inline"] = {"rightsized": policy["Statement"]} if policy and policy["Statement"] else {}
            r.props["attached"] = []
        out.append(r)
    return out


def rightsize(resources: list[Resource], name: str, legit: list[dict], attack: list[dict] | None = None) -> dict:
    """Trim one identity to what it legitimately used, and prove it.

    legit: CloudTrail records of normal use (the policy is built from these only)
    attack: optional records of a known-bad session as the same identity, to measure what the cut prevents"""
    found = [p for p in frigg.principals(resources)[0] if p.name == name]
    if not found:
        raise KeyError(f"no IAM user or role named {name!r} in the inventory")
    p = found[0]
    used = usage(legit, p.id)
    policy = minimal_policy(used)
    boundary = p.boundary

    def allowed(req: forseti.Request, identity) -> bool:
        return forseti.evaluate(req, identity=identity, boundary=boundary).allowed

    new = [("rightsized", policy)]
    broken = [f"{r.action} {r.resource}" for r in used if not allowed(r, new)]
    granted = _granted(p.policies)
    used_actions = {r.action.lower() for r in used}
    unused = [g for g in granted if not any(fnmatch.fnmatchcase(a, g.lower()) for a in used_actions)]

    blocked = []
    if attack:
        for e in attack:
            req = gleipnir.to_request(e)
            if req is None or _caller(e) != p.id:
                continue
            if allowed(req, p.policies) and not allowed(req, new):
                blocked.append({"event": e.get("eventID"), "call": f"{req.action} {req.resource}"})

    before = [x for x in frigg.analyze(resources)["paths"] if x["start"] == name]
    after = [x for x in frigg.analyze(_with_policy(resources, name, policy))["paths"] if x["start"] == name]
    return {
        "principal": p.id, "name": name, "kind": p.kind,
        "calls": len(used), "granted": granted, "unused": unused,
        "policy": policy if policy["Statement"] else None,
        "advice": ("disable it: no legitimate use in this window" if not policy["Statement"]
                   else f"replace its {len(p.policies)} policy(ies) with the one below"),
        "legit_broken": broken,
        "attack_calls_blocked": blocked,
        "paths_before": [x["summary"] for x in before if x["severity"] in ("critical", "high")],
        "paths_after": [x["summary"] for x in after if x["severity"] in ("critical", "high")],
    }

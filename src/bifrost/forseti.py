"""Forseti: the god who settles every dispute. An IAM policy evaluation engine.

Answers the question all of cloud security comes back to: "is this principal
allowed to do this action, on this resource, in this context?" It follows
AWS's documented evaluation logic, in this order:

  0. sts:GetCallerIdentity is always allowed: no policy can deny it.
  1. An explicit Deny in ANY policy wins.                     deny beats allow
  2. Organization SCPs must allow the action.                 a ceiling, never a grant
  3. A resource-based policy that names the caller allows it. (same account)
  4. A permissions boundary must allow it.                    a ceiling on identity policies
  5. A session policy must allow it.
  6. An identity-based policy must allow it.
     Anything else is an implicit deny.

Statements support Action/NotAction, Resource/NotResource, Principal/NotPrincipal
and Condition with the string, ARN, numeric, date, Bool, IP and Null operators,
the ...IfExists suffix, the ForAnyValue:/ForAllValues: set prefixes, and policy
variables such as ${aws:username}.

Frigg (attack paths) and Gleipnir (guardrail replay) both ask Forseti. The
unit tests in tests/test_forseti.py pin each rule to AWS's documented behaviour.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

UNDENIABLE = {"sts:getcalleridentity"}  # "No permissions are required", and a Deny can't stop it


class PolicyError(ValueError):
    """A policy AWS would reject (for example an unknown condition operator)."""


@dataclass
class Request:
    principal: str                       # caller ARN, e.g. arn:aws:iam::123456789012:user/hodr
    action: str                          # service:Action, e.g. s3:GetObject
    resource: str = "*"                  # resource ARN ("*" for actions without one)
    context: dict = field(default_factory=dict)  # condition keys: {"aws:SourceIp": "10.0.0.1", ...}


@dataclass
class Decision:
    allowed: bool
    effect: str          # Allow | ExplicitDeny | ImplicitDeny
    reason: str
    statement: str = ""  # "<policy>/<Sid>" that decided it

    def __bool__(self) -> bool:
        return self.allowed


# --------------------------------------------------------------------------
# Policy documents
# --------------------------------------------------------------------------

def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def statements(doc) -> list[dict]:
    """A policy (JSON string, dict, or list of statements) -> list of statement dicts."""
    if doc is None:
        return []
    if isinstance(doc, str):
        doc = json.loads(doc)
    if isinstance(doc, list):
        return [s for s in doc if isinstance(s, dict)]
    return [s for s in _as_list(doc.get("Statement")) if isinstance(s, dict)]


def _glob(pattern: str, value: str, ignore_case: bool = False) -> bool:
    """IAM wildcards: * matches any run of characters, ? exactly one."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.S | (re.I if ignore_case else 0)) is not None


# --------------------------------------------------------------------------
# Policy variables: ${aws:username}, ${aws:PrincipalTag/team}, ${*}, ...
# --------------------------------------------------------------------------

_VAR = re.compile(r"\$\{([^}]+)\}")
_UNRESOLVED = object()


def _lookup(ctx: dict, key: str):
    """Condition keys are case-insensitive (tag values are not)."""
    if key in ctx:
        return ctx[key]
    low = key.lower()
    for k, v in ctx.items():
        if k.lower() == low:
            return v
    return None


def _substitute(text: str, ctx: dict):
    if "${" not in text:
        return text
    missing = False

    def repl(m):
        nonlocal missing
        inner = m.group(1)
        if inner in ("*", "?", "$"):
            return inner
        name, _, default = inner.partition(",")
        value = _lookup(ctx, name.strip())
        if value is None:
            default = default.strip()
            if default.startswith("'") and default.endswith("'") and len(default) >= 2:
                return default[1:-1]
            missing = True
            return ""
        return str(value[0] if isinstance(value, list) and value else value)

    out = _VAR.sub(repl, text)
    return _UNRESOLVED if missing else out


# --------------------------------------------------------------------------
# Conditions
# --------------------------------------------------------------------------

def _to_date(v):
    s = str(v)
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return datetime.fromtimestamp(float(s), tz=timezone.utc)
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _arn_like(pattern: str, value: str) -> bool:
    p, v = pattern.split(":", 5), value.split(":", 5)
    if len(p) != len(v):
        return False
    return all(_glob(a, b) for a, b in zip(p, v, strict=True))


def _ip_in(cidr: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def _num(cmp):
    def op(want, have):
        try:
            return cmp(float(have), float(want))
        except (TypeError, ValueError):
            return False
    return op


def _date(cmp):
    def op(want, have):
        try:
            return cmp(_to_date(have), _to_date(want))
        except (TypeError, ValueError):
            return False
    return op


# operator -> (does one request value match one policy value?, negated?)
_POSITIVE = {
    "StringEquals": lambda w, h: str(h) == str(w),
    "StringEqualsIgnoreCase": lambda w, h: str(h).lower() == str(w).lower(),
    "StringLike": lambda w, h: _glob(str(w), str(h)),
    "ArnEquals": lambda w, h: str(h) == str(w),
    "ArnLike": lambda w, h: _arn_like(str(w), str(h)),
    "IpAddress": lambda w, h: _ip_in(str(w), str(h)),
    "NumericEquals": _num(lambda h, w: h == w),
    "NumericLessThan": _num(lambda h, w: h < w),
    "NumericLessThanEquals": _num(lambda h, w: h <= w),
    "NumericGreaterThan": _num(lambda h, w: h > w),
    "NumericGreaterThanEquals": _num(lambda h, w: h >= w),
    "DateEquals": _date(lambda h, w: h == w),
    "DateLessThan": _date(lambda h, w: h < w),
    "DateLessThanEquals": _date(lambda h, w: h <= w),
    "DateGreaterThan": _date(lambda h, w: h > w),
    "DateGreaterThanEquals": _date(lambda h, w: h >= w),
    "Bool": lambda w, h: str(h).lower() == str(w).lower(),
}
_NEGATED = {
    "StringNotEquals": "StringEquals",
    "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
    "StringNotLike": "StringLike",
    "ArnNotEquals": "ArnEquals",
    "ArnNotLike": "ArnLike",
    "NotIpAddress": "IpAddress",
    "NumericNotEquals": "NumericEquals",
    "DateNotEquals": "DateEquals",
}


def _condition_holds(operator: str, key: str, wanted, ctx: dict) -> bool:
    op = operator
    set_op = None
    if ":" in op:
        set_op, op = op.split(":", 1)
        if set_op not in ("ForAnyValue", "ForAllValues"):
            raise PolicyError(f"unknown set operator {set_op}")
    if_exists = op.endswith("IfExists") and op != "IfExists"
    if if_exists:
        op = op[: -len("IfExists")]

    have = _lookup(ctx, key)
    present = have is not None and have != []
    wanted = _as_list(wanted)

    if op == "Null":
        # Null: true  -> the key must be absent; Null: false -> it must be present
        return any(str(w).lower() == ("false" if present else "true") for w in wanted)

    negated = op in _NEGATED
    base = _NEGATED.get(op, op)
    if base not in _POSITIVE:
        raise PolicyError(f"unknown condition operator {operator}")
    match = _POSITIVE[base]

    resolved = []
    for w in wanted:
        sub = _substitute(str(w), ctx) if isinstance(w, str) else w
        if sub is not _UNRESOLVED:
            resolved.append(sub)

    if not present:
        if set_op == "ForAllValues":
            return True                       # vacuously true for an empty set
        if if_exists or negated:
            return True                       # documented: absent key + negated/IfExists -> true
        return False

    values = _as_list(have)

    def one(value) -> bool:
        hit = any(match(w, value) for w in resolved)
        return not hit if negated else hit

    if set_op == "ForAllValues":
        return all(one(v) for v in values)
    return any(one(v) for v in values)        # ForAnyValue, and single-valued keys


def conditions_hold(condition: dict | None, ctx: dict) -> bool:
    """Every operator AND every key must hold; values within one key are OR'ed."""
    for operator, block in (condition or {}).items():
        for key, wanted in (block or {}).items():
            if not _condition_holds(operator, key, wanted, ctx):
                return False
    return True


# --------------------------------------------------------------------------
# Principals (resource-based policies and role trust policies)
# --------------------------------------------------------------------------

def account_of(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def role_of_session(arn: str) -> str | None:
    """arn:aws:sts::1:assumed-role/name/session -> arn:aws:iam::1:role/name (path not in session ARNs)."""
    m = re.match(r"arn:aws:sts::(\d+):assumed-role/([^/]+)/", arn)
    return f"arn:aws:iam::{m.group(1)}:role/{m.group(2)}" if m else None


def _principal_values(principal) -> list[tuple[str, str]]:
    if principal == "*":
        return [("AWS", "*")]
    out = []
    for kind, vals in (principal or {}).items():
        out += [(kind, str(v)) for v in _as_list(vals)]
    return out


def principal_match(principal, caller: str) -> str | None:
    """How a Principal element matches the caller: 'direct', 'account', 'any', or None.

    'account' (arn:aws:iam::123:root or "123") delegates to the account's own
    identity policies: in the same account it does not grant anything by itself.
    """
    caller_role = role_of_session(caller)
    for kind, value in _principal_values(principal):
        if value == "*":
            return "any"
        if kind == "AWS":
            if value == caller or (caller_role and _same_role(value, caller_role)):
                return "direct"
            if value in (account_of(caller), f"arn:aws:iam::{account_of(caller)}:root"):
                return "account"
        elif value == caller:  # Service / Federated principals are matched by name
            return "direct"
    return None


def _same_role(policy_arn: str, session_role: str) -> bool:
    # A role's ARN may include a path; the session ARN never does.
    if policy_arn == session_role:
        return True
    m = re.match(r"arn:aws:iam::(\d+):role/(?:.*/)?([^/]+)$", policy_arn)
    return bool(m) and session_role == f"arn:aws:iam::{m.group(1)}:role/{m.group(2)}"


# --------------------------------------------------------------------------
# Statement matching
# --------------------------------------------------------------------------

def _matches(st: dict, req: Request, ctx: dict, resource_policy: bool) -> str | None:
    """None if the statement does not apply; else 'direct' / 'account' / 'any' / 'identity'."""
    action = req.action.lower()
    if st.get("NotAction"):
        if any(_glob(a, action, ignore_case=True) for a in _as_list(st["NotAction"])):
            return None
    elif not any(_glob(a, action, ignore_case=True) for a in _as_list(st.get("Action"))):
        return None

    if st.get("NotResource") or st.get("Resource"):
        key = "NotResource" if st.get("NotResource") else "Resource"
        hit = False
        for pattern in _as_list(st[key]):
            pattern = _substitute(str(pattern), ctx)
            if pattern is not _UNRESOLVED and _glob(pattern, req.resource):
                hit = True
                break
        if hit == (key == "NotResource"):
            return None
    # (Trust policies have no Resource element: they apply to the role itself.)

    how = "identity"
    if resource_policy:
        if st.get("NotPrincipal"):
            if principal_match(st["NotPrincipal"], req.principal):
                return None
            how = "any"
        else:
            how = principal_match(st.get("Principal"), req.principal)
            if how is None:
                return None

    if not conditions_hold(st.get("Condition"), ctx):
        return None
    return how


def _context(req: Request) -> dict:
    ctx = dict(req.context)
    ctx.setdefault("aws:PrincipalArn", role_of_session(req.principal) or req.principal)
    ctx.setdefault("aws:PrincipalAccount", account_of(req.principal))
    m = re.search(r":user/(?:.*/)?([^/]+)$", req.principal)
    if m:
        ctx.setdefault("aws:username", m.group(1))
    return ctx


def _label(source: str, st: dict) -> str:
    return f"{source}/{st.get('Sid') or '(no Sid)'}"


def _named(docs, name: str) -> list[tuple[str, dict]]:
    """[(label, statement)] for a list of docs, or of (name, doc) pairs."""
    out = []
    for i, d in enumerate(docs or []):
        label, doc = d if isinstance(d, tuple) else (f"{name}[{i}]", d)
        out += [(label, st) for st in statements(doc)]
    return out


def _layers(identity, resource, boundary, scps, session, rcps) -> dict[str, list]:
    return {
        "rcp": _named(rcps, "rcp"),
        "scp": _named(scps, "scp") if scps is not None else [],
        "resource": _named(resource, "resource-policy"),
        # a boundary / session policy is ONE document (a dict, JSON, or a list of statements)
        "boundary": _named([("permissions boundary", boundary)] if boundary is not None else [], "boundary"),
        "session": _named([("session policy", session)] if session is not None else [], "session"),
        "identity": _named(identity, "identity"),
    }


LAYERS = [("rcp", "Resource control policies"), ("scp", "Service control policies"), ("resource", "Resource policy"),
          ("boundary", "Permissions boundary"), ("session", "Session policy"), ("identity", "Identity policies")]


def explain(req: Request, identity=(), resource=(), boundary=None, scps=None, session=None, rcps=()) -> dict:
    """The decision plus every layer AWS looks at, in order: which statements allow, which deny, and which
    layer is absent. evaluate() stops at the first decisive statement; this shows the whole picture
    (the offline twin of IAM's access troubleshooter)."""
    decision = evaluate(req, identity, resource, boundary, scps, session, rcps)
    ctx = _context(req)
    layers = _layers(identity, resource, boundary, scps, session, rcps)
    present = {"rcp": bool(rcps), "scp": scps is not None, "resource": bool(resource),
               "boundary": boundary is not None, "session": session is not None, "identity": True}
    rows = []
    for key, title in LAYERS:
        allows, denies = [], []
        for label, st in layers[key]:
            if _matches(st, req, ctx, resource_policy=(key == "resource")) is None:
                continue
            (denies if st.get("Effect") == "Deny" else allows).append(_label(label, st))
        rows.append({"layer": key, "title": title, "present": present[key], "statements": len(layers[key]),
                     "allows": allows, "denies": denies})
    return {"request": {"principal": req.principal, "action": req.action, "resource": req.resource},
            "decision": {"allowed": decision.allowed, "effect": decision.effect, "reason": decision.reason,
                         "statement": decision.statement},
            "layers": rows, "context": {k: v for k, v in ctx.items() if isinstance(v, (str, int, float, bool))}}


def evaluate(req: Request, identity=(), resource=(), boundary=None, scps=None, session=None, rcps=()) -> Decision:
    """Decide one request. Each policy argument is a list of documents, or of
    (label, document) pairs so the Decision can say which policy decided.
    scps=None means "not in an organization" (no SCP layer at all).
    rcps: resource control policies, the resource-side ceiling. AWS keeps the
    default RCPFullAWSAccess attached, so only their explicit Denies matter, and
    unlike SCPs they also bind callers from outside the organization."""
    action = req.action.lower()
    if action in UNDENIABLE:
        return Decision(True, "Allow", f"{req.action} needs no permission and cannot be denied")

    ctx = _context(req)
    layers = _layers(identity, resource, boundary, scps, session, rcps)
    hits: dict[str, list] = {k: [] for k in layers}
    for layer, stmts in layers.items():
        for label, st in stmts:
            how = _matches(st, req, ctx, resource_policy=(layer == "resource"))
            if how is None:
                continue
            if st.get("Effect") == "Deny":
                return Decision(False, "ExplicitDeny", f"explicit Deny in {_label(label, st)}", _label(label, st))
            hits[layer].append((label, st, how))
    # (rcp: RCPFullAWSAccess is always attached, so a missing Allow never denies)

    if scps is not None and not hits["scp"]:
        return Decision(False, "ImplicitDeny", "no SCP allows it (organization guardrail)")

    if action.startswith("sts:assumerole") and layers["resource"] and not hits["resource"]:
        # a role's trust policy is mandatory: an identity policy alone never lets you in
        return Decision(False, "ImplicitDeny", "the role's trust policy doesn't trust the caller")

    for label, st, how in hits["resource"]:
        if how in ("direct", "any"):
            return Decision(True, "Allow", f"resource policy names the caller: {_label(label, st)}", _label(label, st))

    if boundary is not None and not hits["boundary"]:
        return Decision(False, "ImplicitDeny", "outside the permissions boundary")
    if session is not None and not hits["session"]:
        return Decision(False, "ImplicitDeny", "outside the session policy")
    if hits["identity"]:
        label, st, _ = hits["identity"][0]
        return Decision(True, "Allow", f"allowed by {_label(label, st)}", _label(label, st))
    return Decision(False, "ImplicitDeny", "no policy allows it")

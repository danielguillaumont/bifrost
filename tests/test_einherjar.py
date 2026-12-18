"""Einherjar: Frigg scored against pathfinding.cloud, and the techniques it added for that."""

from __future__ import annotations

import json
from pathlib import Path

from bifrost import einherjar, frigg
from bifrost.model import from_plan

ACCOUNT = "123456789012"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def test_the_catalogue_is_vendored_at_a_pinned_commit():
    cat = einherjar.catalogue()
    assert len(cat["commit"]) == 40 and cat["license"] == "Apache-2.0"
    assert len(cat["paths"]) >= 90
    assert {p["category"] for p in cat["paths"]} == {"self-escalation", "principal-access", "new-passrole", "existing-passrole"}


def test_frigg_finds_every_catalogued_path_and_flags_no_twin():
    result = einherjar.run()
    s = result["summary"]
    missed = [r["id"] for r in result["paths"] if r["status"] != "found"]
    flagged = [(r["id"], n["what"]) for r in result["paths"] for n in r["negatives"] if n["flagged"]]
    assert missed == [] and s["found_scoped"] == s["paths"]
    assert flagged == [] and s["negatives"] > 300


def test_the_v5_baseline_is_kept_for_the_before_and_after():
    base = json.loads((Path(einherjar.__file__).parent / "data" / "einherjar-baseline-v5.json").read_text(encoding="utf-8"))
    assert base["summary"]["found"] == 19 and base["catalogue"]["commit"] == einherjar.catalogue()["commit"]


def test_an_attacker_names_what_it_creates():
    # least privilege scopes new functions by name; the attacker just picks a name that fits
    path = next(p for p in einherjar.catalogue()["paths"] if p["id"] == "lambda-001")
    account, actor = einherjar.build(path, path["required"])
    user = account[0]
    user.props["inline"]["access"] = [
        {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
         "Resource": f"arn:aws:lambda:ca-central-1:{ACCOUNT}:function:reports-*"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCOUNT}:role/admin-role"}]
    assert einherjar.reaches_admin(account, actor)
    user.props["inline"]["access"][0]["Resource"] = "arn:aws:lambda:ca-central-1:999999999999:function:*"
    assert not einherjar.reaches_admin(account, actor)  # another account's functions are no use here


def _rc(address: str, values: dict) -> dict:
    return {"address": address, "mode": "managed", "type": address.split(".")[0],
            "change": {"actions": ["create"], "after": values, "after_unknown": {}}}


def test_a_plan_shows_workloads_and_groups_to_frigg():
    plan = {
        "resource_changes": [
            _rc("aws_iam_user.dev", {"name": "dev", "path": "/"}),
            _rc("aws_iam_user_policy.dev", {"name": "deploy", "user": "dev", "policy": json.dumps({"Statement": [
                {"Effect": "Allow", "Action": ["lambda:UpdateFunctionCode", "iam:PutGroupPolicy"], "Resource": "*"}]})}),
            _rc("aws_iam_role.nightly", {"name": "nightly", "path": "/", "assume_role_policy": json.dumps({"Statement": [
                {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})}),
            _rc("aws_iam_role_policy_attachment.nightly", {"role": "nightly", "policy_arn": ADMIN}),
            _rc("aws_lambda_function.nightly", {"function_name": "nightly-report"}),
            _rc("aws_iam_group.devs", {"name": "devs", "path": "/"}),
            _rc("aws_iam_user_group_membership.dev", {"user": "dev", "groups": ["devs"]}),
        ],
        "configuration": {"root_module": {"resources": [
            {"address": "aws_lambda_function.nightly", "expressions": {"role": {"references": ["aws_iam_role.nightly.arn", "aws_iam_role.nightly"]}}},
            {"address": "aws_iam_role_policy_attachment.nightly", "expressions": {"role": {"references": ["aws_iam_role.nightly.name"]}}},
        ]}},
    }
    resources = from_plan(plan)
    workload = next(r for r in resources if r.kind == "workload")
    assert workload.props == {"type": "lambda:function", "role": f"arn:aws:iam::{ACCOUNT}:role/nightly"}
    assert next(r for r in resources if r.kind == "iam_user").props["groups"] == ["devs"]
    hops = [h["via"] for p in frigg.analyze(resources)["paths"] if p["start"] == "dev" and p["sink"] == "admin"
            for h in p["hops"]]
    assert any("UpdateFunctionCode on lambda:function nightly-report" in v for v in hops) or \
        any("its group devs" in v for v in hops)
    # and each technique works on its own
    only_lambda = [r for r in resources if r.kind != "iam_group"]
    assert any("UpdateFunctionCode" in h["via"] for p in frigg.analyze(only_lambda)["paths"]
               if p["start"] == "dev" and p["sink"] == "admin" for h in p["hops"])


def test_a_full_key_slot_needs_delete_first():
    path = next(p for p in einherjar.catalogue()["paths"] if p["id"] == "iam-003")
    account, actor = einherjar.build(path, ["iam:CreateAccessKey"])
    assert not einherjar.reaches_admin(account, actor)       # two keys already: CreateAccessKey alone fails
    account, actor = einherjar.build(path, ["iam:CreateAccessKey", "iam:DeleteAccessKey"])
    assert einherjar.reaches_admin(account, actor)

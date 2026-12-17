"""Huginn ("thought"): Odin's raven that flies over the realm every day.

Cloud security posture management (CSPM). Read-only:
  1. inventory: read the LIVE account through the AWS API into the Resource model
  2. posture:   run Tyr's laws on it (the same laws Heimdall ran on the plan)
  3. drift:     compare live against Terraform state; anything changed by hand
                (ClickOps) or created outside the code is reported

Uses only Describe/Get/List calls, so in a real account it runs under the
AWS-managed SecurityAudit policy.
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from . import realm, tyr
from .model import Resource, managed_policy_statements, parse_policy

DRIFT_SEVERITY = "medium"
SERVICE_STAND_IN_PATH = "/aws-service/"


def _tags(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list or []}


def _err(e: ClientError) -> str:
    return e.response["Error"]["Code"]


def inventory(clients) -> list[Resource]:
    """clients: a callable(service) -> boto3 client. Returns live resources."""
    s3, ec2, iam, ct, kms = (clients(s) for s in ("s3", "ec2", "iam", "cloudtrail", "kms"))
    out: list[Resource] = []

    # S3
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        props = {"public_access_block": None, "versioning": False, "encryption": None, "policy": None}
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            props["public_access_block"] = {
                "block_public_acls": cfg.get("BlockPublicAcls", False), "block_public_policy": cfg.get("BlockPublicPolicy", False),
                "ignore_public_acls": cfg.get("IgnorePublicAcls", False), "restrict_public_buckets": cfg.get("RestrictPublicBuckets", False)}
        except ClientError:
            pass
        props["versioning"] = s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            props["encryption"] = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        except ClientError:
            pass
        try:
            props["policy"] = parse_policy(s3.get_bucket_policy(Bucket=name)["Policy"])
        except ClientError:
            pass
        try:
            tags = _tags(s3.get_bucket_tagging(Bucket=name)["TagSet"])
        except ClientError:
            tags = {}
        out.append(Resource("s3_bucket", name, f"arn:aws:s3:::{name}", props, tags, "live"))

    # VPCs, flow logs, security groups
    flows = {f["ResourceId"] for f in ec2.describe_flow_logs()["FlowLogs"]}
    for v in ec2.describe_vpcs()["Vpcs"]:
        tags = _tags(v.get("Tags"))
        out.append(Resource("vpc", tags.get("Name", v["VpcId"]), v["VpcId"],
                            {"flow_logs": v["VpcId"] in flows, "cidr": v["CidrBlock"]}, tags, "live"))
    for g in ec2.describe_security_groups()["SecurityGroups"]:
        def rules(perms):
            out_rules = []
            for p in perms:
                cidrs = [r["CidrIp"] for r in p.get("IpRanges", [])] + [r["CidrIpv6"] for r in p.get("Ipv6Ranges", [])]
                if not cidrs and not p.get("UserIdGroupPairs"):
                    continue
                out_rules.append({"from_port": p.get("FromPort", 0), "to_port": p.get("ToPort", 0),
                                  "protocol": str(p.get("IpProtocol")), "cidrs": sorted(cidrs)})
            return out_rules
        tags = _tags(g.get("Tags"))
        out.append(Resource("security_group", g["GroupName"], g["GroupId"], {
            "ingress": rules(g.get("IpPermissions", [])), "egress": rules(g.get("IpPermissionsEgress", [])),
            "is_default": g["GroupName"] == "default"}, tags, "live"))

    # IAM users and roles
    today = realm.now()
    for u in iam.list_users()["Users"]:
        name = u["UserName"]
        if u.get("Path", "/").startswith(SERVICE_STAND_IN_PATH):
            continue  # the emulator's stand-in for an AWS service, not a real identity
        inline = {p: parse_policy(iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"])
                  for p in iam.list_user_policies(UserName=name)["PolicyNames"]}
        attached = [{"arn": a["PolicyArn"], "statements": _managed(iam, a["PolicyArn"])}
                    for a in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]]
        keys = [{"id": k["AccessKeyId"], "status": k["Status"], "age_days": (today - k["CreateDate"]).days}
                for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]]
        tags = _tags(iam.list_user_tags(UserName=name).get("Tags"))
        out.append(Resource("iam_user", name, u["Arn"], {"path": u.get("Path", "/"), "inline": inline,
                                                          "attached": attached, "access_keys": keys}, tags, "live"))
    for r in iam.list_roles()["Roles"]:
        name = r["RoleName"]
        if r.get("Path", "/").startswith("/aws-service-role/"):
            continue
        boundary_arn = (iam.get_role(RoleName=name)["Role"].get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        inline = {p: parse_policy(iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"])
                  for p in iam.list_role_policies(RoleName=name)["PolicyNames"]}
        attached = [{"arn": a["PolicyArn"], "statements": _managed(iam, a["PolicyArn"])}
                    for a in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]]
        tags = _tags(iam.list_role_tags(RoleName=name).get("Tags"))
        out.append(Resource("iam_role", name, r["Arn"], {
            "path": r.get("Path", "/"), "inline": inline, "attached": attached,
            "trust": parse_policy(r["AssumeRolePolicyDocument"]),
            "boundary_arn": boundary_arn, "boundary": _managed(iam, boundary_arn) if boundary_arn else None}, tags, "live"))

    # CloudTrail
    for t in ct.describe_trails()["trailList"]:
        status = ct.get_trail_status(Name=t["TrailARN"])
        tags = {}
        try:
            for rt in ct.list_tags(ResourceIdList=[t["TrailARN"]])["ResourceTagList"]:
                tags.update(_tags(rt.get("TagsList")))
        except ClientError:
            pass
        out.append(Resource("cloudtrail", t["Name"], t["TrailARN"], {
            "multi_region": t.get("IsMultiRegionTrail", False), "log_validation": t.get("LogFileValidationEnabled", False),
            "kms": t.get("KmsKeyId"), "logging": status.get("IsLogging", False)}, tags, "live"))

    # KMS (customer-managed keys only)
    for k in kms.list_keys()["Keys"]:
        meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
        if meta.get("KeyManager") != "CUSTOMER":
            continue
        tags = {t["TagKey"]: t["TagValue"] for t in kms.list_resource_tags(KeyId=k["KeyId"]).get("Tags", [])}
        rotation = meta["KeyState"] == "Enabled" and kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"]
        if meta["KeyState"] != "Enabled":
            rotation = True  # rotation can't be read on a disabled key; KMS-02 reports the real problem
        out.append(Resource("kms_key", tags.get("Name", k["KeyId"]), meta["Arn"],
                            {"rotation": rotation, "state": meta["KeyState"], "key_id": k["KeyId"]}, tags, "live"))
    return out


def _managed(iam, arn: str):
    stmts = managed_policy_statements(arn)
    if stmts is not None:
        return stmts
    try:
        pol = iam.get_policy(PolicyArn=arn)["Policy"]
        doc = iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"]
        return parse_policy(doc)
    except ClientError:
        return []


# --------------------------------------------------------------------------
# Drift: live vs Terraform state
# --------------------------------------------------------------------------

def _comparable(r: Resource) -> dict:
    p = r.props
    if r.kind == "security_group":
        return {"ingress": sorted((x["from_port"], x["to_port"], x["protocol"], tuple(x["cidrs"])) for x in p["ingress"])}
    if r.kind in ("iam_user", "iam_role"):
        return {"inline policies": sorted(p["inline"]), "attached policies": sorted(a["arn"] or "?" for a in p["attached"])}
    if r.kind == "s3_bucket":
        return {"public access block": p["public_access_block"], "versioning": p["versioning"], "encryption": p["encryption"]}
    if r.kind == "cloudtrail":
        return {"logging": p["logging"]}
    if r.kind == "kms_key":
        return {"state": p["state"], "rotation": p["rotation"]}
    return {}


def drift(live: list[Resource], state: list[Resource], ignore_inline: set[str] = frozenset()) -> list[dict]:
    """What changed outside Terraform. ignore_inline: policy names under an active incident hold."""
    managed = {(r.kind, r.name): r for r in state}
    out = []
    for r in live:
        key = (r.kind, r.name)
        if key not in managed:
            if r.kind in ("iam_user", "iam_role", "s3_bucket", "security_group") and r.tags.get("access-tier") != "break-glass":
                out.append({"resource": r.label, "change": "exists in the account but not in Terraform (unmanaged)",
                            "severity": "high" if r.kind.startswith("iam") else DRIFT_SEVERITY})
            continue
        want, have = _comparable(managed[key]), _comparable(r)
        for field, expected in want.items():
            actual = have.get(field)
            if field == "inline policies":
                actual = [n for n in actual if n not in ignore_inline]
            if field == "state":
                continue  # state JSON carries no key state; KMS-02 covers it
            if actual != expected:
                extra = ""
                if isinstance(expected, list) and isinstance(actual, list):
                    added = [x for x in actual if x not in expected]
                    removed = [x for x in expected if x not in actual]
                    extra = "; ".join(filter(None, [f"added {added}" if added else "", f"removed {removed}" if removed else ""]))
                out.append({"resource": r.label, "change": f"{field} differs from code" + (f": {extra}" if extra else ""),
                            "severity": DRIFT_SEVERITY, "expected": expected, "actual": actual})
    return out


def patrol(clients, state: list[Resource], ignore_inline: set[str] = frozenset(), live: list[Resource] | None = None) -> dict:
    live = live if live is not None else inventory(clients)
    report = tyr.evaluate(live, live=True)
    report["drift"] = drift(live, state, ignore_inline)
    report["inventory"] = [{"kind": r.kind, "name": r.name, "id": r.address} for r in live]
    return report

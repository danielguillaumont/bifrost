"""Start the moto server with one emulator gap closed.

moto evaluates S3 bucket policies, but it skips condition operators it does not
support (like Bool). A TLS-only guard such as

    Deny s3:* if aws:SecureTransport = false

therefore becomes "Deny s3:* always", and every request is refused. On real
AWS, clients use HTTPS, so the guard never fires. Here, Ratatoskr plays the
TLS edge, so TLS-only Deny statements are treated as satisfied. Every other
bucket-policy statement is evaluated by moto as normal.

A second gap: moto crashes on trust policies whose Principal is an AWS service
(ec2.amazonaws.com). Those now match only the emulator's stand-in for that
service, so the app gets EC2 instance-role credentials the way it would on AWS.

A third: in a trust policy, moto treats a statement whose Principal doesn't name
the caller as an explicit Deny. On AWS that statement simply doesn't apply, so a
trust policy with two statements (a service and a user) works for both.

A fourth: the AWS provider v6 sends a new bucket's tags inside CreateBucket.
moto ignores them, so every plan would show the tags as missing. They are now
applied as if PutBucketTagging had been called.
"""

from __future__ import annotations

import json
import re
import sys


def _is_tls_guard(statement: dict) -> bool:
    cond = statement.get("Condition") or {}
    return (statement.get("Effect") == "Deny" and list(cond) == ["Bool"]
            and str(cond["Bool"].get("aws:SecureTransport", "")).lower() == "false")


def _service_principal_match(statement: dict, caller_arn: str) -> bool:
    """Does a trust statement's Principal match the caller? moto only knows
    {"AWS": ...} and crashes on {"Service": ...}. A caller under the
    /aws-service/ path stands in for that AWS service (see emulator.py)."""
    expected = statement.get("Principal")
    if not expected or expected == "*":
        return True
    if not isinstance(expected, dict):
        return False
    aws = expected.get("AWS")
    aws = aws if isinstance(aws, list) else [aws] if aws else []
    if "*" in aws or caller_arn in aws:
        return True
    services = expected.get("Service")
    services = services if isinstance(services, list) else [services] if services else []
    # moto drops the user's path from the caller ARN, so match on the service-style name
    m = re.match(r"arn:aws:iam::\d+:user/(?:.*/)?([a-z0-9-]+\.amazonaws\.com)$", caller_arn or "")
    return bool(m and m.group(1) in services)


def _create_bucket_tags(body: bytes | str | None) -> dict[str, str]:
    """Tags sent inside CreateBucket (newer S3 feature, used by AWS provider v6)."""
    if not body:
        return {}
    import xmltodict

    try:
        tags = xmltodict.parse(body)["CreateBucketConfiguration"]["Tags"]["Tag"]
    except (KeyError, TypeError, ValueError):
        return {}
    tags = tags if isinstance(tags, list) else [tags]
    return {t["Key"]: t.get("Value") or "" for t in tags}


def _patch() -> None:
    from moto.iam.access_control import IAMPolicy, IAMPolicyStatement, PermissionResult
    from moto.s3.models import FakeBucket
    from moto.s3.responses import S3Response

    put_bucket = S3Response._bucket_response_put

    def bucket_response_put(self, request, bucket_name, querystring):
        result = put_bucket(self, request, bucket_name, querystring)
        tags = {} if querystring else _create_bucket_tags(self.body)
        if tags:
            self.backend.put_bucket_tagging(bucket_name, tags)
        return result

    S3Response._bucket_response_put = bucket_response_put

    is_permitted = IAMPolicyStatement.is_action_permitted

    def statement_permits(self, action, resource="*", principal=None, incoming_condition_values=None):
        if principal and self._statement.get("Principal") not in (None, "*") \
                and not _service_principal_match(self._statement, principal):
            return PermissionResult.NEUTRAL  # not about this caller: the statement doesn't apply
        return is_permitted(self, action, resource, None, incoming_condition_values)

    IAMPolicyStatement.is_action_permitted = statement_permits

    def get_permission(self, action: str, resource: str):
        if self.policy is None:
            return PermissionResult.NEUTRAL
        doc = json.loads(self.policy.decode())
        stmts = doc.get("Statement", [])
        stmts = stmts if isinstance(stmts, list) else [stmts]
        kept = [s for s in stmts if not _is_tls_guard(s)]
        if not kept:
            return PermissionResult.NEUTRAL
        return IAMPolicy(json.dumps({**doc, "Statement": kept})).is_action_permitted(action, resource)

    FakeBucket.get_permission = get_permission


def main() -> None:
    _patch()
    from moto.server import main as moto_main

    moto_main(sys.argv[1:])


if __name__ == "__main__":
    main()

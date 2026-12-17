"""Start the moto server with one emulator gap closed.

moto evaluates S3 bucket policies, but it skips condition operators it does not
support (like Bool). A TLS-only guard such as

    Deny s3:* if aws:SecureTransport = false

therefore becomes "Deny s3:* always", and every request is refused. On real
AWS, clients use HTTPS, so the guard never fires. Here, Ratatoskr plays the
TLS edge, so TLS-only Deny statements are treated as satisfied. Every other
bucket-policy statement is evaluated by moto as normal.
"""

from __future__ import annotations

import json
import sys


def _is_tls_guard(statement: dict) -> bool:
    cond = statement.get("Condition") or {}
    return (statement.get("Effect") == "Deny" and list(cond) == ["Bool"]
            and str(cond["Bool"].get("aws:SecureTransport", "")).lower() == "false")


def _patch() -> None:
    from moto.iam.access_control import IAMPolicy, PermissionResult
    from moto.s3.models import FakeBucket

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

"""Mimir: keeper of the well of wisdom, who remembers how things were.

Recovery from ransomware using S3 versioning. Loki "encrypted" every object
by overwriting it, but on a versioned bucket an overwrite only adds a new
version: the original is still there underneath.

For each object in Freyr's ledger, Mimir walks its versions newest to oldest,
finds the newest one whose SHA-256 matches the ledger, and copies it back on
top. Objects the attacker created (the ransom note) get a delete marker. The
attacker's versions are kept as evidence. Then every object is hashed again.

RPO (data lost) = objects that could not be restored; RTO = how long it took.
"""

from __future__ import annotations

import time

from . import realm


def _sha(s3, bucket: str, key: str, version: str | None = None) -> str:
    kw = {"VersionId": version} if version else {}
    return realm.sha256_bytes(s3.get_object(Bucket=bucket, Key=key, **kw)["Body"].read())


def restore(s3, ledger: dict[str, str], bucket: str = realm.VAULT_BUCKET) -> dict:
    t0 = time.perf_counter()
    restored, intact, lost, removed = [], [], [], []

    versions: dict[str, list[dict]] = {}
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            versions.setdefault(v["Key"], []).append(v)
    for vs in versions.values():
        vs.sort(key=lambda v: v["LastModified"], reverse=True)

    for key, want in ledger.items():
        if _sha(s3, bucket, key) == want:
            intact.append(key)
            continue
        good = next((v for v in versions.get(key, []) if _sha(s3, bucket, key, v["VersionId"]) == want), None)
        if not good:
            lost.append(key)
            continue
        s3.copy_object(Bucket=bucket, Key=key, CopySource={"Bucket": bucket, "Key": key, "VersionId": good["VersionId"]})
        restored.append({"key": key, "from_version": good["VersionId"]})

    for key in versions:
        if key not in ledger:
            s3.delete_object(Bucket=bucket, Key=key)  # delete marker; versions stay as evidence
            removed.append(key)

    verified = [k for k in ledger if _sha(s3, bucket, k) == ledger[k]]
    rto_ms = round((time.perf_counter() - t0) * 1000)
    return {
        "bucket": bucket,
        "objects": len(ledger),
        "restored": restored,
        "already_intact": intact,
        "removed": removed,
        "lost": lost,
        "verified": len(verified),
        "all_verified": len(verified) == len(ledger),
        "rpo_objects_lost": len(lost),
        "rto_ms": rto_ms,
    }

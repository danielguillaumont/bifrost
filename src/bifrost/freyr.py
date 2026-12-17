"""Freyr: the god of prosperity, and Asgard's business application.

Freyr's app writes synthetic customer records into Baldr's vault and reads
them back, the way a real workload would. While it writes, it keeps a ledger
of SHA-256 checksums: Mimir uses that ledger later to prove every restored
object is byte-for-byte what the app wrote.

Höðr, an engineer, also has a normal working day from the VPN. That gives
Muninn a baseline of "what normal looks like" for his access key.
"""

from __future__ import annotations

import json
import random

from . import realm

FIRST = ["Astrid", "Bjorn", "Dagny", "Eir", "Frode", "Gudrun", "Halvar", "Ingrid", "Leif", "Sigrid", "Ulf", "Ylva"]
LAST = ["Arnesen", "Berg", "Dahl", "Eide", "Haugen", "Lund", "Moen", "Nygaard", "Strand", "Vik"]
RECORDS = 12


def customer(i: int) -> dict:
    rnd = random.Random(i)  # deterministic: same records every run
    first, last = rnd.choice(FIRST), rnd.choice(LAST)
    return {
        "customer_id": f"C-{1000 + i}",
        "name": f"{first} {last}",
        "email": f"{first.lower()}.{last.lower()}@example.com",
        "plan": rnd.choice(["free", "pro", "enterprise"]),
        "lifetime_value_cad": rnd.randint(50, 25000),
        "synthetic": True,
    }


def work_day(s3, bucket: str = realm.VAULT_BUCKET, count: int = RECORDS) -> dict[str, str]:
    """Write `count` records, read two back. Returns the ledger {key: sha256}."""
    ledger = {}
    for i in range(count):
        key = f"app/customers/C-{1000 + i}.json"
        body = json.dumps(customer(i), indent=2).encode()
        s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json")
        ledger[key] = realm.sha256_bytes(body)
    for key in list(ledger)[:2]:
        s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    return ledger


def hodr_normal_day(clients) -> int:
    """Höðr checks a few things from the office VPN. Returns calls made."""
    s3, iam, sts = clients("s3"), clients("iam"), clients("sts")
    sts.get_caller_identity()
    s3.list_buckets()
    iam.list_users()
    iam.get_user(UserName="hodr")
    return 4

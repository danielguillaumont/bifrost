"""Refresh the vendored Stratus Red Team recordings (Valkyrie's answer key).

Stratus Red Team (https://github.com/DataDog/stratus-red-team, Apache-2.0) is
Datadog's library of cloud attack techniques. For most AWS techniques it also
publishes the CloudTrail records a real detonation left behind. This script
downloads one commit, keeps the fields a detection can use, and writes them to
src/bifrost/data/stratus-aws.json:

  python scripts/refresh_stratus.py            # latest commit
  python scripts/refresh_stratus.py <sha>      # a given commit

Upstream already randomizes accounts, IPs and resource ids. This also removes
what no detection should look at and nobody needs published twice: the
operator's name and email, access key ids, SSH keys, certificates, tokens and
the vendor of the AI model.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import urllib.request
from datetime import date
from pathlib import Path

REPO = "DataDog/stratus-red-team"
OUT = Path(__file__).resolve().parents[1] / "src" / "bifrost" / "data" / "stratus-aws.json"
KEEP = ("eventTime", "eventID", "eventName", "eventSource", "awsRegion", "sourceIPAddress", "userAgent",
        "errorCode", "requestParameters", "additionalEventData", "recipientAccountId")
OPAQUE = {"sshpublickey", "x509certificatedata", "nexttoken", "clienttoken"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MODEL = re.compile(r"\b[a-z0-9]+\.[a-z0-9-]+-v\d+:\d+\b")  # a Bedrock model id names a vendor; which one doesn't matter here


def latest() -> str:
    with urllib.request.urlopen(f"https://api.github.com/repos/{REPO}/commits/HEAD", timeout=30) as r:
        return json.load(r)["sha"]


def people(events: list[dict]) -> set[str]:
    """IAM users the tool didn't create: whoever ran it."""
    names = {(e.get("userIdentity") or {}).get("userName") for e in events if (e.get("userIdentity") or {}).get("type") == "IAMUser"}
    return {n for n in names if n and "stratus" not in n}


def scrub(value, names=frozenset()):
    if isinstance(value, dict):
        return {k: "<removed>" if k.lower() in OPAQUE else scrub(v, names) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, names) for v in value]
    if isinstance(value, str):
        value = MODEL.sub("vendor.text-model-v1:0", EMAIL.sub("operator@example.com", value))
        for n in names:
            value = value.replace(n, "operator")
    return value


def record(event: dict, keys: dict[str, str], names: set[str]) -> dict:
    out = {k: scrub(event[k], names) for k in KEEP if event.get(k) is not None}
    u = event.get("userIdentity") or {}
    ident = {k: scrub(u[k], names) for k in ("type", "arn", "accountId", "userName", "invokedBy") if u.get(k)}
    if u.get("accessKeyId"):
        ident["accessKeyId"] = keys.setdefault(u["accessKeyId"], f"recorded-key-{len(keys) + 1}")
    issuer = (u.get("sessionContext") or {}).get("sessionIssuer") or {}
    if issuer:
        ident["sessionContext"] = {"sessionIssuer": {k: scrub(issuer[k], names) for k in ("type", "arn", "userName") if issuer.get(k)}}
    out["userIdentity"] = ident
    if event.get("eventName") == "ConsoleLogin":  # the outcome of a sign-in is only in the response
        out["responseElements"] = event.get("responseElements")
    return out


def main(sha: str | None) -> None:
    sha = sha or latest()
    with urllib.request.urlopen(f"https://codeload.github.com/{REPO}/tar.gz/{sha}", timeout=120) as r:
        archive = tarfile.open(fileobj=io.BytesIO(r.read()), mode="r:gz")
    names, logs = {}, {}
    for member in archive.getmembers():
        path = member.name.split("/", 1)[-1]
        if m := re.fullmatch(r"docs/attack-techniques/AWS/(aws\..+)\.md", path):
            text = archive.extractfile(member).read().decode("utf-8")
            names[m[1]] = re.search(r"^# (.+)$", text, re.M)[1].strip()
        elif m := re.fullmatch(r"docs/detonation-logs/(aws\..+)\.json", path):
            logs[m[1]] = json.loads(archive.extractfile(member).read())
    techniques = []
    for tid, name in sorted(names.items()):
        keys: dict[str, str] = {}
        events = sorted(logs.get(tid, []), key=lambda e: e["eventTime"])
        techniques.append({"id": tid, "name": name, "tactic": tid.split(".")[1], "events": [record(e, keys, people(events)) for e in events]})
    head = {"source": f"https://github.com/{REPO}", "commit": sha, "license": "Apache-2.0", "retrieved": date.today().isoformat(),
            "note": "CloudTrail records from docs/detonation-logs, a subset of their fields. The operator's name and email, "
                    "access key ids, SSH keys, certificates and tokens are removed; AI model ids are generic."}
    # one record per line: small, and a refresh gives a readable diff
    body = ",\n".join(
        json.dumps({k: v for k, v in t.items() if k != "events"}, ensure_ascii=False)[:-1] + ', "events": ['
        + ("\n  " + ",\n  ".join(json.dumps(e, ensure_ascii=False) for e in t["events"]) + "\n " if t["events"] else "") + "]}"
        for t in techniques)
    OUT.write_text(json.dumps(head, indent=1, ensure_ascii=False)[:-2] + ',\n "techniques": [\n' + body + "\n]}\n", encoding="utf-8")
    json.loads(OUT.read_text(encoding="utf-8"))
    print(f"{len(techniques)} AWS techniques, {sum(bool(t['events']) for t in techniques)} with a recording, "
          f"{sum(len(t['events']) for t in techniques)} records from {REPO}@{sha[:7]} -> {OUT}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)

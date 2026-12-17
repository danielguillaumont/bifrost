"""Thor: protector of Asgard. Automated incident response (SOAR playbook).

Given an incident from Muninn, Thor runs the playbook in NIST 800-61 order:

  1. Preserve evidence  copy the incident's CloudTrail records, hash them (chain of custody)
  2. Contain            explicit Deny-all on every identity involved + deactivate their keys
  3. Repair defenses    restart the audit trail, cancel the KMS key deletion
  4. Verify             replay the attacker's keys: every call must now be AccessDenied
  5. Eradicate          remove the backdoor user and the attacker's policy, retire
                        the hand-made (ClickOps) user that started it all

The quarantine policy mirrors what AWS itself attaches to leaked keys
(AWSCompromisedKeyQuarantineV3): an explicit Deny always beats any Allow,
so containment holds even though the attacker gave himself admin.
"""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from . import realm

QUARANTINE = "thor-quarantine"
QUARANTINE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "ThorQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}],
}


class Playbook:
    def __init__(self, clients, home: realm.Home):
        self.c = clients
        self.home = home
        self.actions: list[dict] = []
        self.t0 = time.perf_counter()

    def log(self, phase: str, action: str, target: str, result: str = "done"):
        self.actions.append({"phase": phase, "action": action, "target": target, "result": result,
                             "at": realm.iso(), "elapsed_ms": round((time.perf_counter() - self.t0) * 1000)})

    def preserve(self, incident: dict, trail: list[dict]) -> dict:
        ids = {eid for a in incident["alerts"] for eid in a["event_ids"]}
        keys, ips = set(incident["access_keys"]), {ip for ip in incident["source_ips"] if not realm.is_internal(ip)}
        related = [e for e in trail if e.get("eventID") in ids
                   or (e.get("userIdentity") or {}).get("accessKeyId") in keys or e.get("sourceIPAddress") in ips]
        path = self.home.dir("evidence") / f"{incident['id']}.jsonl"
        path.write_text("".join(json.dumps(e) + "\n" for e in related), encoding="utf-8")
        digest = realm.sha256_file(path)
        self.log("Preserve", "Saved CloudTrail evidence", f"{path.name} ({len(related)} records)", f"sha256 {digest[:16]}…")
        return {"file": str(path), "records": len(related), "sha256": digest}

    def contain(self, users: list[str]) -> None:
        iam = self.c("iam")
        for user in users:
            iam.put_user_policy(UserName=user, PolicyName=QUARANTINE, PolicyDocument=json.dumps(QUARANTINE_POLICY))
            self.log("Contain", "Attached explicit Deny-all", user)
            for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
                if k["Status"] == "Active":
                    iam.update_access_key(UserName=user, AccessKeyId=k["AccessKeyId"], Status="Inactive")
                    self.log("Contain", "Deactivated access key", f"{user}/{k['AccessKeyId']}")

    def repair(self) -> None:
        ct, kms = self.c("cloudtrail"), self.c("kms")
        for t in ct.describe_trails()["trailList"]:
            if not ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"):
                ct.start_logging(Name=t["TrailARN"])
                self.log("Repair", "Restarted audit logging", t["Name"])
        for k in kms.list_keys()["Keys"]:
            meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            if meta.get("KeyManager") == "CUSTOMER" and meta["KeyState"] == "PendingDeletion":
                kms.cancel_key_deletion(KeyId=k["KeyId"])
                kms.enable_key(KeyId=k["KeyId"])  # cancelling leaves the key Disabled
                self.log("Repair", "Cancelled key deletion and re-enabled key", k["KeyId"])

    def verify(self, replay: list[dict]) -> bool:
        ok = all(r["result"] != "ok" for r in replay)
        self.log("Verify", f"Replayed attacker keys ({len(replay)} calls)", "all denied" if ok else "STILL WORKING",
                 "contained" if ok else "FAILED")
        return ok

    def eradicate(self, users: list[str]) -> None:
        iam = self.c("iam")
        for user in users:
            for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
                iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
            for p in iam.list_user_policies(UserName=user)["PolicyNames"]:
                iam.delete_user_policy(UserName=user, PolicyName=p)
            for p in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]:
                iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
            try:
                iam.delete_login_profile(UserName=user)
            except ClientError:
                pass
            iam.delete_user(UserName=user)
            self.log("Eradicate", "Deleted IAM user (keys, policies, user)", user)


def iam_users(incident: dict) -> list[str]:
    """Identities in the incident that are IAM user names."""
    return [i for i in incident["identities"] if i and not i.startswith("arn:") and i != "anonymous"]

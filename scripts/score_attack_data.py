"""Score Muninn on recordings it wasn't written for: Splunk's attack_data.

Muninn's v7 detections were written with Stratus Red Team's recordings open, so
a full score there says "covers what it was shown". This is the check on that:
a second library (https://github.com/splunk/attack_data, Apache-2.0), scored
with the detections frozen before anyone opened it. That first score stays in
src/bifrost/data/valkyrie-unseen.json next to today's.

  python scripts/score_attack_data.py <cache-folder>            # download (40 MB) and score
  python scripts/score_attack_data.py <cache-folder> --write    # and record it as today's score

The rule for what is scored was fixed first: one native CloudTrail file from
every AWS folder under datasets/attack_techniques. Some of those files are a
whole day's log with the attack somewhere inside, so an alert only counts when
it includes the API call the recording is about (ABOUT, from its title). That
stricter rule came after the first run and lowered it from 24 to 20.

The recordings aren't vendored: they are large and full of other people's names.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bifrost import muninn, valkyrie

REPO, SHA = "splunk/attack_data", "5950536c6392deaf5332da997ce41c48f4ac4e05"
DATA = Path(valkyrie.__file__).parent / "data" / "valkyrie-unseen.json"
ABOUT = {  # folder -> the call(s) its title names
    "aws_ec2_multiple_ssh_public_keys_uploaded": "SendSSHPublicKey", "aws_login_sfa": "ConsoleLogin",
    "aws_create_policy_version": "CreatePolicyVersion", "aws_createaccesskey": "CreateAccessKey",
    "aws_createloginprofile": "CreateLoginProfile", "aws_setdefaultpolicyversion": "SetDefaultPolicyVersion",
    "aws_updateloginprofile": "UpdateLoginProfile", "aws_iam_discovery_sequence": "List|Get",
    "aws_invoke_model_access_denied": "InvokeModel", "aws_iam_role_created_with_external_trust": "CreateRole",
    "aws_iam_delete_policy": "DeletePolicy", "aws_iam_failure_group_deletion": "DeleteGroup",
    "aws_iam_successful_group_deletion": "DeleteGroup", "aws_login_failure": "ConsoleLogin",
    "aws_rds_password_reset": "ModifyDBInstance", "aws_mulitple_failed_console_login": "ConsoleLogin",
    "aws_multiple_login_fail_per_user": "ConsoleLogin", "aws_exfil_datasync": "CreateTask|JobCreated|PutBucketReplication",
    "aws_concurrent_sessions_from_different_ips": "DescribeEventAggregates", "aws_password_policy": "UpdateAccountPasswordPolicy|DeleteAccountPasswordPolicy",
    "aws_ecr_container_upload": "PutImage", "aws_updatelambdafunctioncode": "UpdateFunctionCode",
    "aws_delete_knowledge_base": "DeleteKnowledgeBase", "decommissioned_buckets": "PutBucket|DeleteBucket",
    "aws_kms_key": "DisableKey|ScheduleKeyDeletion|PutKeyPolicy|CreateKey", "s3_file_encryption": "CopyObject",
    "aws_bucket_version": "PutBucketVersioning", "aws_security_scanner": "Describe|List|Get",
    "aws_cloudwatch_logs_high_volume_retrieval": "GetLogEvents", "aws_exfil_high_no_getobject": "GetObject",
    "aws_s3_public_bucket": "PutBucketAcl", "aws_ami_shared_public": "ModifyImageAttribute",
    "aws_snapshot_exfil": "ModifySnapshotAttribute", "aws_getpassworddata": "GetPasswordData",
    "aws_anomalous_secrets_manager_batch_retrieval": "BatchGetSecretValue",
    "aws_new_mfa_method_registered_for_user": "CreateVirtualMFADevice|EnableMFADevice",
    "aws_create_acl": "CreateNetworkAcl", "aws_delete_acl": "DeleteNetworkAcl", "aws_bedrock_delete_guardrails": "DeleteGuardrail",
    "aws_bedrock_delete_model_invocation_logging": "DeleteModelInvocationLogging",
    "aws_delete_security_services": "Delete", "delete_cloudwatch_log_group": "DeleteLogGroup", "put_bucketlifecycle": "PutBucketLifecycle",
    "stop_delete_cloudtrail": "StopLogging|DeleteTrail", "update_cloudtrail": "UpdateTrail",
    "aws_authorize_security_group": "AuthorizeSecurityGroup", "aws_ec2_startup_script_modification": "ModifyInstanceAttribute",
    "aws_bedrock_list_foundation_model_failures": "ListFoundationModels", "aws_iam_accessdenied_discovery_events": "Describe|List|Get",
    "aws_iam_assume_role_policy_brute_force": "AssumeRole|UpdateAssumeRolePolicy", "aws_iam_excessive_list_command_usage": "List",
    "aws_failed_mfa": "ConsoleLogin", "aws_mfa_disabled": "DeactivateMFADevice|DeleteVirtualMFADevice",
    # only an alert about the many addresses would count, and Muninn has none for sign-ins
    "aws_console_login_multiple_ips": None,
}


def folders() -> dict[str, str]:
    with urllib.request.urlopen(f"https://api.github.com/repos/{REPO}/git/trees/{SHA}?recursive=1", timeout=60) as r:
        tree = json.load(r)["tree"]
    found: dict[str, list] = {}
    for p in (t["path"] for t in tree if t["type"] == "blob"):
        if (p.startswith("datasets/attack_techniques/") and p.endswith(".json") and re.search("aws|cloudtrail", p, re.I)
                and not re.search("asl_ocsf|security_lake|scanning_findings", p)):  # other schemas
            found.setdefault(p.rsplit("/", 1)[0], []).append(p)
    return {f: sorted(ps)[0] for f, ps in sorted(found.items())}


def fetch(cache: Path) -> list[Path]:
    cache.mkdir(parents=True, exist_ok=True)

    def get(item):
        folder, path = item
        out = cache / (folder.split("/", 2)[2].replace("/", "__") + ".json")
        if not out.exists():
            with urllib.request.urlopen(f"https://media.githubusercontent.com/media/{REPO}/{SHA}/{path}", timeout=90) as r:
                out.write_bytes(r.read())
        return out
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(get, folders().items()))


def records(path: Path) -> list[dict]:
    """The files mix JSON lines, arrays, {"Records": []} and SIEM exports that wrap the raw record."""
    text, out, i = path.read_text(encoding="utf-8", errors="replace"), [], 0
    decoder = json.JSONDecoder()
    while i < len(text):
        if text[i] in " \r\n\t,":
            i += 1
            continue
        try:
            found, i = decoder.raw_decode(text, i)
        except ValueError:
            i = text.find("\n", i) + 1 or len(text)
            continue
        for x in found if isinstance(found, list) else found.get("Records", [found]) if isinstance(found, dict) else []:
            x = x.get("_raw", x) if isinstance(x, dict) else x
            x = x.get("result", x) if isinstance(x, dict) and "eventName" not in x else x
            if isinstance(x, str):
                try:
                    x = json.loads(x)
                except ValueError:
                    continue
            if isinstance(x, dict) and "eventName" in x and "eventTime" in x:
                out.append(x)
    for n, e in enumerate(out):
        e["eventID"] = f"r{n}"  # some files repeat ids
        e.setdefault("recipientAccountId", (e.get("userIdentity") or {}).get("accountId") or "0")
    return out


def score(files: list[Path]) -> dict:
    recognized, missed, unreadable = {}, [], []
    for f in files:
        events = records(f)
        if not events:
            unreadable.append(f.stem)
            continue
        about = ABOUT[f.stem.rsplit("__", 1)[1]]
        events = valkyrie.plain(events)
        names = {e["eventID"]: e["eventName"] for e in events}
        by, _ = valkyrie.judge(events)
        right = sorted({a.detection for a in muninn.detect(events) if a.detection in by and about
                        and any(re.match(about, names[i]) for i in a.event_ids)})
        if right:
            recognized[f.stem] = right
        else:
            missed.append(f.stem)
    return {"recordings": len(recognized) + len(missed), "recognized": len(recognized), "by": recognized, "missed": missed,
            "unreadable": unreadable}


if __name__ == "__main__":
    result = score(fetch(Path(sys.argv[1])))
    print(f"{result['recognized']}/{result['recordings']} recognized for the right reason; "
          f"{len(result['unreadable'])} without raw CloudTrail records")
    for name in result["missed"]:
        print("  missed", name)
    if "--write" in sys.argv:
        saved = json.loads(DATA.read_text(encoding="utf-8"))
        saved["now"] = result
        DATA.write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8")

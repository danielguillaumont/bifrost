"""Valkyries ("choosers of the slain"): Muninn judged on attacks someone else recorded.

Ragnarök scores Muninn on attacks this repository wrote, in an emulator. The
Valkyries bring real ones: Stratus Red Team (Datadog, Apache-2.0) detonates AWS
attack techniques in a live account and publishes the CloudTrail records each
one left behind. Muninn reads them and has to say what happened.

    bifrost valkyrie                     the score
    bifrost valkyrie -v                  every recording and twin

How a recording is scored:
  recognized   Muninn raised an alert about what was done
  newcomer     the only alerts were about who did it: a key or address nobody
               had seen before. Useful, but it would fire on any call, so it
               doesn't count
  missed       nothing

Which alerts are "about who did it" isn't a list somebody keeps: every recording
is replayed with each call swapped for a harmless one by an ordinary user at the
same address and time (`control`). What still fires there gets no credit.

Names give nothing away: the tool's user agent and the words it puts in resource
names are replaced before Muninn sees them (`plain`).

A detection that fires on everything would score full marks, so each recording
also has twins: the same records with the one thing that made them an attack
changed (`TWINS`). None may raise an alert. The recordings are someone else's;
the twins are ours, written by hand.
"""

from __future__ import annotations

import copy
import json
import re
from importlib import resources

from . import muninn, realm

HINTS = re.compile(r"stratus[-_ ]?red[-_ ]?team|malicious|backdoor|exfiltration", re.I)
INSIDE = realm.IP_HODR
USER_AGENT = realm.UA_HODR
PIPELINE_UA = "APN/1.0 HashiCorp/1.0 Terraform/1.17.3 terraform-provider-aws/6.75.0"


def recordings() -> dict:
    return json.loads((resources.files("bifrost") / "data" / "stratus-aws.json").read_text(encoding="utf-8"))


def plain(events: list[dict]) -> list[dict]:
    """The same records without the words that give the tool away."""
    out = json.loads(HINTS.sub("app", json.dumps(events)))
    for e in out:
        e["userAgent"] = USER_AGENT
    return out


def control(events: list[dict]) -> list[dict]:
    """An ordinary user making harmless calls from the same places at the same times."""
    out = []
    for e in events:
        account = e.get("recipientAccountId", realm.ACCOUNT_ID)
        out.append({"eventTime": e["eventTime"], "eventID": e["eventID"], "eventSource": "sts.amazonaws.com",
                    "eventName": "GetCallerIdentity", "awsRegion": e.get("awsRegion"), "userAgent": USER_AGENT,
                    "sourceIPAddress": e.get("sourceIPAddress"), "recipientAccountId": account,
                    "userIdentity": {"type": "IAMUser", "userName": "operator", "accountId": account,
                                     "arn": f"arn:aws:iam::{account}:user/operator",
                                     "accessKeyId": (e.get("userIdentity") or {}).get("accessKeyId", "recorded-key")}})
    return out


# --------------------------------------------------------------------------
# Twins: the innocent neighbour of each recording
# --------------------------------------------------------------------------

def _named(events, *names):
    return [e for e in events if e["eventName"].startswith(names)]


def _set(events, **fields):
    for e in events:
        e.update(copy.deepcopy(fields))
    return events


def _params(events, **values):
    for e in events:
        e["requestParameters"] = {**(e.get("requestParameters") or {}), **copy.deepcopy(values)}
    return events


def _ok(events):
    for e in events:
        e.pop("errorCode", None)
    return events


def _account(e):
    return e["recipientAccountId"]


def pipeline(events):
    """The deploy pipeline makes the same change."""
    return _set(events, userAgent=PIPELINE_UA, sourceIPAddress=realm.IP_TERRAFORM)


def _share(field, make):
    """The same share, but with the owner's own account."""
    def twin(events):
        for e in events:
            e["requestParameters"][field] = make(_account(e))
        return events
    return twin


def _one_instance(events):
    text = json.dumps(events)
    ids = sorted(set(re.findall(r"\bi-[0-9A-Za-z]{8,17}\b", text)))
    for i in ids[1:]:
        text = text.replace(i, ids[0])
    out = json.loads(text)
    for e in out:
        p = e.get("requestParameters") or {}
        if isinstance(p.get("instanceIds"), list):
            p["instanceIds"] = p["instanceIds"][:1]
    return out


PIPELINE = ("the deploy pipeline does it", pipeline)
TWINS: dict[str, list[tuple]] = {
    "aws.credential-access.ec2-get-password-data": [
        ("one instance's password, once", lambda ev: _ok(_named(ev, "GetPasswordData")[:1]))],
    "aws.credential-access.ec2-steal-instance-credentials": [
        ("the instance uses its own credentials", lambda ev: _set(
            [e for e in ev if e["userIdentity"]["type"] == "AssumedRole"], sourceIPAddress=realm.IP_APP))],
    "aws.credential-access.secretsmanager-batch-retrieve-secrets": [
        ("one batch of three named secrets", lambda ev: _set(ev[:1], requestParameters={"secretIdList": ["db", "smtp", "cache"]}))],
    "aws.credential-access.secretsmanager-retrieve-secrets": [
        ("an app polling the same secret", lambda ev: _params(_named(ev, "GetSecretValue"), secretId="db")),
        ("an app reading its three secrets", lambda ev: _named(ev, "GetSecretValue")[:3])],
    "aws.credential-access.ssm-retrieve-securestring-parameters": [
        ("plain parameters, nothing decrypted", lambda ev: _params(ev, withDecryption=False)),
        ("an app reading one page of its settings", lambda ev: _named(ev, "GetParameters")[:1])],
    "aws.defense-evasion.cloudtrail-delete": [PIPELINE, ("listing trails", lambda ev: _set(ev, eventName="DescribeTrails"))],
    "aws.defense-evasion.cloudtrail-event-selectors": [
        PIPELINE, ("reading the selectors", lambda ev: _set(ev, eventName="GetEventSelectors"))],
    "aws.defense-evasion.cloudtrail-stop": [PIPELINE, ("switching logging on", lambda ev: _set(ev, eventName="StartLogging"))],
    "aws.defense-evasion.dns-delete-logs": [
        PIPELINE, ("switching query logs on", lambda ev: _set(ev, eventName="CreateResolverQueryLogConfig"))],
    "aws.defense-evasion.organizations-leave": [
        ("looking at the organization", lambda ev: _ok(_set(_named(ev, "LeaveOrganization"), eventName="DescribeOrganization")))],
    "aws.defense-evasion.vpc-remove-flow-logs": [PIPELINE, ("switching flow logs on", lambda ev: _set(ev, eventName="CreateFlowLogs"))],
    "aws.discovery.ec2-download-user-data": [
        ("one instance's user data, once", lambda ev: _ok(_named(ev, "DescribeInstanceAttribute")[:1])),
        ("instance types, not user data", lambda ev: _ok(_params(_named(ev, "DescribeInstanceAttribute"), attribute="instanceType")))],
    "aws.execution.ec2-launch-unusual-instances": [
        PIPELINE, ("one small instance", lambda ev: _ok(_params(_named(ev, "RunInstances"), instanceType="t3.small", instancesSet={
            "items": [{"imageId": "ami-1", "minCount": 1, "maxCount": 1}]})))],
    "aws.execution.ec2-user-data": [
        PIPELINE, ("a resize", lambda ev: _set(_named(ev, "ModifyInstanceAttribute"), requestParameters={
            "instanceId": "i-0123456789abcdef0", "instanceType": {"value": "t3.large"}}))],
    "aws.execution.ssm-send-command": [
        ("a patch run on the same fleet", lambda ev: _params(_named(ev, "SendCommand"), documentName="AWS-RunPatchBaseline")),
        ("a command on one instance", lambda ev: _one_instance(_named(ev, "SendCommand")))],
    "aws.execution.ssm-start-session": [("one instance, three sessions", _one_instance)],
    "aws.exfiltration.ec2-security-group-open-port-22-ingress": [
        PIPELINE, ("SSH from one address", lambda ev: _params(ev, cidrIp="198.51.100.7/32")),
        ("public HTTPS", lambda ev: _params(ev, fromPort=443, toPort=443))],
    "aws.exfiltration.ec2-share-ami": [
        PIPELINE, ("shared with its own account", _share("launchPermission", lambda a: {"add": {"items": [{"userId": a}]}})),
        ("a share taken back", lambda ev: _params(ev, launchPermission={"remove": {"items": [{"userId": "846424999548"}]}}))],
    "aws.exfiltration.ec2-share-ebs-snapshot": [
        PIPELINE, ("shared with its own account", _share("createVolumePermission", lambda a: {"add": {"items": [{"userId": a}]}})),
        ("a share taken back", lambda ev: _params(ev, createVolumePermission={"remove": {"items": [{"groups": "all"}]}}))],
    "aws.exfiltration.ec2-share-ebs-volume": [PIPELINE, ("shared with its own account", _share("principals", lambda a: [a]))],
    "aws.exfiltration.rds-share-snapshot": [
        PIPELINE, ("shared with its own account", _share("valuesToAdd", lambda a: [a])),
        ("a share taken back", lambda ev: _set(ev, requestParameters={
            "attributeName": "restore", "dBSnapshotIdentifier": "nightly", "valuesToRemove": ["503161813013"]}))],
    "aws.impact.bedrock-invoke-model": [
        PIPELINE, ("an app calling a model it already has", lambda ev: _named(ev, "InvokeModel"))],
    "aws.initial-access.console-login-without-mfa": [
        ("signed in with MFA", lambda ev: _set(ev, additionalEventData={"MFAUsed": "Yes"})),
        ("signed in through single sign-on", lambda ev: _set(ev, userIdentity={
            "type": "AssumedRole", "arn": "arn:aws:sts::562283505220:assumed-role/AWSReservedSSO_Admin/op"})),
        ("a mistyped password", lambda ev: _set(ev, responseElements={"ConsoleLogin": "Failure"}))],
    "aws.lateral-movement.ec2-instance-connect": [("one instance, three times", _one_instance)],
    "aws.lateral-movement.ec2-serial-console-send-ssh-public-key": [
        ("one instance, three times", lambda ev: _one_instance(_named(ev, "SendSerialConsoleSSHPublicKey")))],
    "aws.persistence.iam-backdoor-role": [PIPELINE, ("reading the role", lambda ev: _set(ev, eventName="GetRole"))],
    "aws.persistence.iam-backdoor-user": [PIPELINE, ("listing the user's keys", lambda ev: _set(ev, eventName="ListAccessKeys"))],
    "aws.persistence.iam-create-admin-user": [PIPELINE],
    "aws.persistence.iam-create-backdoor-role": [
        PIPELINE, ("a read-only role for an AWS service", lambda ev: _params(
            ev, policyArn="arn:aws:iam::aws:policy/ReadOnlyAccess", assumeRolePolicyDocument=json.dumps({"Statement": [
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})))],
    "aws.persistence.iam-create-user-login-profile": [
        PIPELINE, ("checking for a console password", lambda ev: _ok(_set(ev, eventName="GetLoginProfile")))],
    "aws.persistence.lambda-backdoor-function": [
        PIPELINE, ("an S3 trigger from its own account", lambda ev: _params(ev, principal="s3.amazonaws.com", sourceAccount=_account(ev[0]))),
        ("invoked by its own account", lambda ev: _params(ev, principal=_account(ev[0])))],
    "aws.persistence.lambda-layer-extension": [
        PIPELINE, ("more memory", lambda ev: _set(ev, requestParameters={"functionName": "app", "memorySize": 512}))],
    "aws.persistence.lambda-overwrite-code": [PIPELINE, ("a dry run", lambda ev: _params(ev, dryRun=True))],
    "aws.persistence.rolesanywhere-create-trust-anchor": [
        PIPELINE, ("listing trust anchors", lambda ev: _set(ev[:1], eventName="ListTrustAnchors"))],
    "aws.persistence.sts-federation-token": [
        ("an MFA session for the same user", lambda ev: _set(ev, eventName="GetSessionToken", requestParameters={"durationSeconds": 3600}))],
    "aws.privilege-escalation.iam-update-user-login-profile": [
        PIPELINE, ("a user changing their own password", lambda ev: _set(ev, eventName="ChangePassword", requestParameters=None))],
}


def judge(events: list[dict], detections=None) -> tuple[list[str], list[str]]:
    """(detections that recognized what was done, detections that only noticed a newcomer)"""
    fired = {a.detection for a in muninn.detect(events, detections)}
    generic = {a.detection for a in muninn.detect(control(events), detections)}
    return sorted(fired - generic), sorted(fired & generic)


def run(detections=None) -> dict:
    data = recordings()
    titles = {d.id: d.title for d in muninn.DETECTIONS}
    rows = []
    for t in data["techniques"]:
        row = {"id": t["id"], "name": t["name"], "tactic": t["tactic"], "records": len(t["events"]), "by": [], "newcomer": [], "twins": []}
        if not t["events"]:
            rows.append({**row, "status": "no recording"})
            continue
        events = plain(t["events"])
        row["by"], row["newcomer"] = judge(events, detections)
        row["status"] = "recognized" if row["by"] else "newcomer" if row["newcomer"] else "missed"
        for what, make in TWINS.get(t["id"], []):
            by, _ = judge(make(copy.deepcopy(events)), detections)
            row["twins"].append({"what": what, "flagged": by})
        rows.append(row)
    scored = [r for r in rows if r["status"] != "no recording"]
    twins = [t for r in scored for t in r["twins"]]
    tactics: dict[str, dict] = {}
    for r in scored:
        c = tactics.setdefault(r["tactic"], {"recordings": 0, "recognized": 0})
        c["recordings"] += 1
        c["recognized"] += r["status"] == "recognized"
    return {
        "generated": realm.iso(),
        "source": {k: data[k] for k in ("source", "commit", "license", "retrieved")},
        "summary": {
            "techniques": len(rows), "recordings": len(scored), "records": sum(r["records"] for r in scored),
            "recognized": sum(r["status"] == "recognized" for r in scored),
            "newcomer_only": sum(r["status"] == "newcomer" for r in scored),
            "missed": sum(r["status"] == "missed" for r in scored),
            "twins": len(twins), "false_positives": sum(bool(t["flagged"]) for t in twins),
        },
        "by_tactic": tactics,
        "titles": {i: titles.get(i, i) for r in scored for i in r["by"]},
        "techniques": rows,
    }


MARK = {"recognized": "✔ recognized", "newcomer": "· newcomer only", "missed": "✘ missed", "no recording": "— no recording"}


def to_markdown(result: dict) -> str:
    s = result["summary"]
    lines = [f"## Valkyrie: Muninn against Stratus Red Team's recordings ({result['source']['commit'][:7]})", "",
             f"**{s['recognized']}/{s['recordings']}** real attack recordings recognized · "
             f"**{s['false_positives']}** false positives in {s['twins']} innocent twins · "
             f"{s['techniques'] - s['recordings']} techniques have no published recording", "",
             "| Tactic | Recognized |", "|---|---:|"]
    lines += [f"| {t} | {c['recognized']}/{c['recordings']} |" for t, c in sorted(result["by_tactic"].items())]
    lines += ["", "| Technique | Muninn | By | Twins |", "|---|---|---|---|"]
    for r in result["techniques"]:
        bad = [t for t in r["twins"] if t["flagged"]]
        twins = f"{len(r['twins']) - len(bad)}/{len(r['twins'])} quiet" + (f" · flagged: {'; '.join(t['what'] for t in bad)}" if bad else "")
        lines.append(f"| {r['name']} | {MARK[r['status']]} | {', '.join(r['by']) or '—'} | {twins if r['twins'] else '—'} |")
    return "\n".join(lines) + "\n"

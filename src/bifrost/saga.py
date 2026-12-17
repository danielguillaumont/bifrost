"""The saga: the whole cloud-security lifecycle in one run, in ten acts.

    Act 1  Heimdall   gate      Terraform plans are checked before deploy (Loki's PR is blocked)
    Act 2  Bifröst    deploy    terraform apply builds Asgard in the local AWS
    Act 3  Freyr      workload  the app writes customer records; Höðr has a normal day
    Act 4  Huginn     posture   live posture scan + drift: flags Höðr's hand-made user
    Act 5  Loki       attack    Höðr's leaked key -> escalate -> evade -> persist -> steal -> ransom
    Act 6  Muninn     detect    detections over the audit trail, correlated into one incident
    Act 7  Thor       respond   preserve evidence, contain, repair, verify, eradicate
    Act 8  Mimir      recover   restore every object from S3 versions, verify SHA-256
    Act 9  Huginn     verify    Terraform drift check + posture back to clean
    Act 10 The Norns  report    blameless postmortem + the Hliðskjálf dashboard

NIST CSF 2.0: Govern (Tyr's laws), Identify/Protect (Heimdall, Huginn),
Detect (Muninn), Respond (Thor), Recover (Mimir).
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from . import freyr, heimdall, hlidskjalf, huginn, loki, mimir, muninn, realm, terraform, thor
from .emulator import Yggdrasil
from .model import from_state
from .realm import act, paint, say, sev

HODR_LEGACY_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "ReadIdentity", "Effect": "Allow", "Action": ["iam:Get*", "iam:List*", "sts:GetCallerIdentity"], "Resource": "*"},
        {"Sid": "SeeBuckets", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"},
        # "so Höðr can fix app permissions himself without a ticket" - the mistletoe
        {"Sid": "SelfServiceFixes", "Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"},
    ],
}


def _create_legacy_hodr(y: Yggdrasil) -> realm.Actor:
    """Höðr's user was made by hand in the console two years ago, before the
    pipeline (and the trail) existed. So it is not in Terraform, and its
    creation is not in the audit log: exactly how ClickOps debt looks."""
    iam = y.direct("iam")
    iam.create_user(UserName="hodr", Tags=[{"Key": "owner", "Value": "hodr"}])
    iam.put_user_policy(UserName="hodr", PolicyName="legacy-ops", PolicyDocument=json.dumps(HODR_LEGACY_POLICY))
    k = iam.create_access_key(UserName="hodr")["AccessKey"]
    return realm.Actor("hodr", k["AccessKeyId"], k["SecretAccessKey"], realm.IP_HODR, realm.UA_HODR)


def _prepare_pr_workspace(root: Path, home: realm.Home) -> Path:
    """CI checks out the PR branch: Asgard's code plus Loki's new file."""
    ws = home.root / "workspaces" / "loki-pr"
    if ws.exists():
        shutil.rmtree(ws)
    ws.mkdir(parents=True)
    for src in list((root / "terraform" / "asgard").glob("*.tf")) + list((root / "terraform" / "loki-pr").glob("*.tf")):
        shutil.copy(src, ws / src.name)
    lock = root / "terraform" / "asgard" / ".terraform.lock.hcl"
    if lock.exists():
        shutil.copy(lock, ws / lock.name)
    return ws


def _print_findings(findings: list[dict], limit: int = 8) -> None:
    for f in findings[:limit]:
        say(f"   {sev(f['severity'])} {f['law']:<11} {f['resource']:<30} {f['message']}")
    if len(findings) > limit:
        say(paint(f"   … and {len(findings) - limit} more", "2"))


def run(home: realm.Home) -> dict:
    if not terraform.available():
        sys.exit("terraform is not on PATH. Install it from https://developer.hashicorp.com/terraform/install")
    root = realm.repo_root()
    reports = home.reports
    for old in reports.glob("*"):
        if old.is_file():
            old.unlink()
    summary: dict = {"started": realm.iso()}
    t_start = time.perf_counter()

    say(paint("\n  ᛒ  B I F R Ö S T  ·  a cloud security saga on AWS\n", "1;36"))
    say("  Growing Yggdrasil: a local AWS account (moto), IAM enforced, every call audited by Ratatoskr…")
    with Yggdrasil(home) as y:
        ep = y.endpoint
        as_ = lambda actor: (lambda svc: realm.client(svc, actor, ep))  # noqa: E731
        odin_ops = lambda ip, ua: realm.Actor("odin", y.odin.access_key, y.odin.secret_key, ip, ua)  # noqa: E731

        # ── Act 1 ──────────────────────────────────────────────────────────
        act(1, "Heimdall", "the gate: scan Terraform plans before anything is deployed")
        asgard_dir = root / "terraform" / "asgard"
        ws = terraform.Workspace(asgard_dir, home, "asgard", ep, y.odin)
        ws.init()
        gate = heimdall.scan_plan(ws.plan(), [(asgard_dir, "terraform/asgard")])
        realm.write_json(reports / "heimdall-asgard.json", gate)
        realm.write_json(reports / "heimdall-asgard.sarif", heimdall.to_sarif(gate))
        (reports / "heimdall-asgard.md").write_text(heimdall.to_markdown(gate, "Heimdall · terraform/asgard"), encoding="utf-8")
        ok = heimdall.passed(gate)
        say(f"   terraform/asgard           {paint('PASSED', '1;32') if ok else paint('BLOCKED', '1;31')}  "
            f"score {gate['score']}/100 · {gate['resources']} resources · {len(gate['findings'])} findings")

        pr_dir = _prepare_pr_workspace(root, home)
        ws_pr = terraform.Workspace(pr_dir, home, "loki-pr", ep, y.odin)
        ws_pr.init()
        pr_gate = heimdall.scan_plan(ws_pr.plan(), [(asgard_dir, "terraform/asgard"), (root / "terraform" / "loki-pr", "terraform/loki-pr")])
        realm.write_json(reports / "heimdall-loki-pr.json", pr_gate)
        realm.write_json(reports / "heimdall-loki-pr.sarif", heimdall.to_sarif(pr_gate))
        (reports / "heimdall-loki-pr.md").write_text(heimdall.to_markdown(pr_gate, "Heimdall · Loki's pull request"), encoding="utf-8")
        pr_ok = heimdall.passed(pr_gate)
        say(f"   Loki's PR (+loki-pr.tf)    {paint('PASSED', '1;32') if pr_ok else paint('BLOCKED', '1;31')}  "
            f"score {pr_gate['score']}/100 · {len(pr_gate['blocking'])} blocking findings")
        _print_findings(pr_gate["findings"], 6)
        summary["gate"] = {"asgard": {"passed": ok, "score": gate["score"]},
                           "loki_pr": {"passed": pr_ok, "score": pr_gate["score"], "findings": len(pr_gate["findings"]),
                                       "blocking": len(pr_gate["blocking"])}}
        if not ok or pr_ok:
            sys.exit("Heimdall's gate did not behave as expected; stopping.")

        # ── Act 2 ──────────────────────────────────────────────────────────
        act(2, "Bifröst", "deploy: terraform apply builds Asgard")
        ws.apply()
        out = ws.outputs()
        state_resources = from_state(ws.state())
        n_tf = len(ws.state().get("values", {}).get("root_module", {}).get("resources", []))
        say(f"   {n_tf} Terraform resources applied: VPC, security groups, KMS key, 2 buckets, CloudTrail,")
        say("   EventBridge detections → Gjallarhorn SNS topic, the app's user, a GitHub OIDC deploy role")
        summary["deploy"] = {"resources": n_tf}

        # ── Act 3 ──────────────────────────────────────────────────────────
        act(3, "Freyr", "the workload: normal traffic, and a baseline")
        hodr = _create_legacy_hodr(y)
        say("   Höðr's IAM user already exists: made by hand in the console 2 years ago (not in Terraform)")
        app = realm.Actor("freyr-app", out["app_access_key_id"], out["app_secret_access_key"], realm.IP_APP, realm.UA_APP)
        ledger = freyr.work_day(as_(app)("s3"))
        realm.write_json(home.dir("mimir") / "ledger.json", ledger)
        say(f"   freyr-app wrote {len(ledger)} customer records to {realm.VAULT_BUCKET} (SHA-256 ledger kept)")
        freyr.hodr_normal_day(as_(hodr))
        say(f"   Höðr worked from the office VPN ({realm.IP_HODR}): his key's normal baseline")

        # ── Act 4 ──────────────────────────────────────────────────────────
        act(4, "Huginn", "posture: scan the live account and compare it with Terraform")
        scout = as_(odin_ops(realm.IP_HUGINN, "bifrost-huginn/2.0"))
        before = huginn.patrol(scout, state_resources)
        realm.write_json(reports / "huginn-before.json", before)
        say(f"   live posture score {paint(str(before['score']) + '/100', '1;33')} · {len(before['inventory'])} resources · "
            f"{len(before['findings'])} findings · {len(before['drift'])} drift")
        _print_findings(before["findings"], 5)
        for d in before["drift"]:
            say(f"   {sev(d['severity'])} DRIFT       {d['resource']:<30} {d['change']}")
        say(paint("   The ticket to remove Höðr's legacy user is still in the backlog…", "2"))
        summary["posture_before"] = {"score": before["score"], "findings": len(before["findings"]), "drift": len(before["drift"])}

        # ── Act 5 ──────────────────────────────────────────────────────────
        act(5, "Loki", "the attack: Höðr's access key leaks in a public dotfiles repo")
        stolen = realm.Actor("hodr", hodr.access_key, hodr.secret_key, realm.IP_LOKI, realm.UA_LOKI)
        attack = loki.attack(ep, stolen, out["trail_name"], out["kms_key_id"])
        realm.write_json(reports / "loki.json", {k: v for k, v in attack.items() if k != "credentials"})
        for s in attack["steps"]:
            say(f"   {paint(s['technique'].ljust(10), '35')} {s['tactic']:<21} {s['what']}")

        # ── Act 6 ──────────────────────────────────────────────────────────
        act(6, "Muninn", "detect: read the audit trail, raise alerts, correlate")
        t_detect = realm.now()
        watch = muninn.watch(y.ratatoskr.recorder.events)
        realm.write_json(reports / "muninn.json", watch)
        for a in watch["alerts"]:
            say(f"   {sev(a['severity'])} {a['detection']} {a['technique']:<10} {a['title']:<52} {paint(a['summary'][:60], '2')}")
        inc = max(watch["incidents"], key=lambda i: (muninn.SEVERITY_ORDER[::-1].index(i["severity"]), len(i["alerts"])))
        first_bad = realm.parse_time(inc["first_seen"])
        mttd = (t_detect - first_bad).total_seconds()
        say(f"   → {paint(inc['id'], '1')} {sev(inc['severity'])} {inc['title']}: {len(inc['alerts'])} alerts, "
            f"identities {', '.join(inc['identities'])}, from {', '.join(i for i in inc['source_ips'] if not realm.is_internal(i))}")
        summary["detect"] = {"events": watch["events"], "alerts": len(watch["alerts"]), "incidents": len(watch["incidents"]),
                             "incident": inc["id"], "severity": inc["severity"], "techniques": inc["techniques"],
                             "mttd_seconds": round(mttd, 3)}

        # ── Act 7 ──────────────────────────────────────────────────────────
        act(7, "Thor", "respond: preserve, contain, repair, verify, eradicate")
        pb = thor.Playbook(as_(odin_ops(realm.IP_THOR, "bifrost-thor/2.0")), home)
        evidence = pb.preserve(inc, y.ratatoskr.recorder.events)
        users = thor.iam_users(inc)
        pb.contain(users)
        pb.repair()
        replay = loki.retry(ep, attack["credentials"])
        contained = pb.verify(replay)
        t_contained = realm.now()
        pb.eradicate(users)
        for a in pb.actions:
            say(f"   {paint(a['phase'].ljust(9), '1;34')} {a['action']:<44} {a['target']}  {paint(a['result'], '2')}")
        response = {"incident": inc["id"], "evidence": evidence, "actions": pb.actions, "replay": replay,
                    "contained": contained, "time_to_contain_seconds": round((t_contained - t_detect).total_seconds(), 3)}
        realm.write_json(reports / "thor.json", response)
        if not contained:
            sys.exit("Containment failed: the attacker's keys still work.")

        # ── Act 8 ──────────────────────────────────────────────────────────
        act(8, "Mimir", "recover: restore the vault from S3 versions")
        rec = mimir.restore(as_(odin_ops(realm.IP_THOR, "bifrost-mimir/2.0"))("s3"), ledger)
        realm.write_json(reports / "mimir.json", rec)
        say(f"   {len(rec['restored'])} objects restored from earlier versions · {len(rec['removed'])} attacker object(s) removed")
        say(f"   SHA-256 verified {rec['verified']}/{rec['objects']} · RPO {rec['rpo_objects_lost']} objects lost · "
            f"RTO {rec['rto_ms']} ms")

        # ── Act 9 ──────────────────────────────────────────────────────────
        act(9, "Huginn", "verify: is the live account back to what the code says?")
        code, drift_plan = ws.drift()
        changes = terraform.changed_resources(drift_plan)
        say(f"   terraform plan -detailed-exitcode → {code} "
            f"({'no drift: live matches code' if code == 0 else f'{len(changes)} resource(s) drifted'})")
        after = huginn.patrol(scout, state_resources)
        realm.write_json(reports / "huginn-after.json", after)
        say(f"   live posture score {paint(str(after['score']) + '/100', '1;32')} · {len(after['findings'])} findings · "
            f"{len(after['drift'])} drift")
        _print_findings(after["findings"])
        summary["posture_after"] = {"score": after["score"], "findings": len(after["findings"]), "drift": len(after["drift"]),
                                    "terraform_exit_code": code}
        trail = list(y.ratatoskr.recorder.events)

    # ── Act 10 ─────────────────────────────────────────────────────────────
    act(10, "The Norns", "report: the blameless postmortem and the dashboard")
    summary.update({
        "finished": realm.iso(),
        "duration_seconds": round(time.perf_counter() - t_start, 1),
        "contained": contained,
        "recovery": {"restored": len(rec["restored"]), "verified": rec["verified"], "objects": rec["objects"],
                     "rpo_objects_lost": rec["rpo_objects_lost"], "rto_ms": rec["rto_ms"]},
        "time_to_contain_seconds": response["time_to_contain_seconds"],
        "trail_events": len(trail),
    })
    realm.write_json(reports / "summary.json", summary)
    write_reports(reports)
    say(f"   {reports / 'postmortem.md'}")
    say(f"   {reports / 'index.html'}  ← open this: Hliðskjálf, Odin's high seat")
    say(paint(f"\n  Saga complete in {summary['duration_seconds']} s. Asgard stands.\n", "1;32"))
    return summary


def write_reports(reports: Path) -> None:
    """Render postmortem.md and index.html from the JSON a saga run saved."""
    r = lambda name: realm.read_json(reports / name)  # noqa: E731
    summary, watch, response = r("summary.json"), r("muninn.json"), r("thor.json")
    inc = next(i for i in watch["incidents"] if i["id"] == response["incident"])
    attack, rec, before, after = r("loki.json"), r("mimir.json"), r("huginn-before.json"), r("huginn-after.json")
    (reports / "postmortem.md").write_text(
        hlidskjalf.postmortem(summary, inc, attack, response, rec, before, after), encoding="utf-8")
    (reports / "index.html").write_text(
        hlidskjalf.render(summary, r("heimdall-asgard.json"), r("heimdall-loki-pr.json"), before, after,
                          attack, watch, inc, response, rec), encoding="utf-8")

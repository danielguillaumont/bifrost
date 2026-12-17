"""The saga: the whole cloud-security lifecycle in one run, in eleven acts.

    Act 1  Heimdall   gate      Terraform plan checked: Tyr's laws + Frigg's attack paths + secret scan
    Act 2  Bifröst    deploy    terraform apply builds Asgard in the local AWS
    Act 3  Freyr      workload  the app runs on an EC2 role; Höðr has a normal day, then pushes his dotfiles
    Act 4  Huginn     posture   live posture + drift; Frigg PREDICTS the attack path
    Act 5  Loki       attack    scrape the leaked key -> escalate -> evade -> persist -> steal -> ransom
    Act 6  Muninn     detect    detections over the audit trail -> one incident; the predicted path was walked
    Act 7  Thor       respond   preserve evidence, contain, repair, verify, eradicate
    Act 8  Mimir      recover   restore every object from S3 versions, verify SHA-256
    Act 9  Gleipnir   prevent   replay the real trail through the guardrails (SCPs): attack blocked, 0 broken
    Act 10 Huginn     verify    a console change is auto-remediated; no drift, no attack paths, posture 100
    Act 11 The Norns  report    postmortem, CIS/NIST compliance, hashed evidence pack, the dashboard

NIST CSF 2.0: Govern (Tyr, compliance), Identify (Huginn, Frigg), Protect (Heimdall,
Gleipnir), Detect (Muninn), Respond (Thor), Recover (Mimir).
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from . import compliance, freyr, frigg, gleipnir, heimdall, hlidskjalf, huginn, leaks, loki, mimir, muninn, realm, terraform, thor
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
IP_ONCALL = "10.20.5.23"
UA_CONSOLE = "AWS Internal (console.aws.amazon.com/ec2)"


def _create_legacy_hodr(y: Yggdrasil) -> realm.Actor:
    """Höðr's user was made by hand in the console two years ago, before the
    pipeline (and the trail) existed. So it is not in Terraform, and its
    creation is not in the audit log: exactly how ClickOps debt looks."""
    iam = y.direct("iam")
    iam.create_user(UserName="hodr", Tags=[{"Key": "owner", "Value": "hodr"}])
    iam.put_user_policy(UserName="hodr", PolicyName="legacy-ops", PolicyDocument=json.dumps(HODR_LEGACY_POLICY))
    k = iam.create_access_key(UserName="hodr")["AccessKey"]
    return realm.Actor("hodr", k["AccessKeyId"], k["SecretAccessKey"], realm.IP_HODR, realm.UA_HODR)


def _push_dotfiles(home: realm.Home, hodr: realm.Actor) -> Path:
    """Höðr backs up his laptop config to a public GitHub repo. One file too many."""
    repo = home.root / "github" / "hodr-dotfiles"
    if repo.exists():
        shutil.rmtree(repo)
    (repo / ".aws").mkdir(parents=True)
    (repo / "README.md").write_text("# dotfiles\nMy shell, git and editor setup. Feel free to copy!\n", encoding="utf-8")
    (repo / ".gitconfig").write_text("[user]\n\tname = Hodr\n[pull]\n\trebase = true\n", encoding="utf-8")
    (repo / ".aws" / "config").write_text(f"[default]\nregion = {realm.REGION}\noutput = json\n", encoding="utf-8")
    (repo / ".aws" / "credentials").write_text(
        f"[default]\naws_access_key_id = {hodr.access_key}\naws_secret_access_key = {hodr.secret_key}\n", encoding="utf-8")
    return repo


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
        say(f"   {sev(f['severity'])} {f['law']:<11} {f['resource']:<30} {f['message'][:90]}")
    if len(findings) > limit:
        say(paint(f"   … and {len(findings) - limit} more", "2"))


def _print_paths(paths: list[dict], limit: int = 4) -> None:
    for p in paths[:limit]:
        say(f"   {sev(p['severity'])} {p['id']}  {p['entry']}: {p['summary']}")
        for h in p["hops"]:
            say(paint(f"              via {h['via']}  ({h['technique']}, granted by {h['grant']})", "2"))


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

    def save(name: str, data) -> None:
        realm.write_json(reports / name, data)

    say(paint("\n  ᛒ  B I F R Ö S T  ·  a cloud security saga on AWS\n", "1;36"))
    say("  Growing Yggdrasil: a local AWS account (moto), IAM enforced, every call audited by Ratatoskr…")
    with Yggdrasil(home) as y:
        ep = y.endpoint

        def as_(actor: realm.Actor):
            return lambda svc: realm.client(svc, actor, ep)

        def odin_ops(ip: str, ua: str) -> realm.Actor:
            return realm.Actor("odin", y.odin.access_key, y.odin.secret_key, ip, ua)

        # ── Act 1 ──────────────────────────────────────────────────────────
        act(1, "Heimdall", "the gate: nothing reaches Asgard unchecked")
        asgard_dir = root / "terraform" / "asgard"
        ws = terraform.Workspace(asgard_dir, home, "asgard", ep, y.odin)
        ws.init()
        gate = heimdall.scan_plan(ws.plan(), [(asgard_dir, "terraform/asgard")])
        save("heimdall-asgard.json", gate)
        save("heimdall-asgard.sarif", heimdall.to_sarif(gate))
        (reports / "heimdall-asgard.md").write_text(heimdall.to_markdown(gate, "Heimdall · terraform/asgard"), encoding="utf-8")
        ok = heimdall.passed(gate)
        say(f"   terraform/asgard           {paint('PASSED', '1;32') if ok else paint('BLOCKED', '1;31')}  "
            f"score {gate['score']}/100 · {gate['resources']} resources · {len(gate['findings'])} findings · "
            f"{len(gate['attack_paths']['findings'])} attack paths")

        pr_dir = _prepare_pr_workspace(root, home)
        ws_pr = terraform.Workspace(pr_dir, home, "loki-pr", ep, y.odin)
        ws_pr.init()
        pr_gate = heimdall.scan_plan(ws_pr.plan(), [(asgard_dir, "terraform/asgard"), (root / "terraform" / "loki-pr", "terraform/loki-pr")])
        opened = frigg.new_paths(gate["attack_paths"], pr_gate["attack_paths"])
        pr_gate["new_attack_paths"] = opened
        save("heimdall-loki-pr.json", pr_gate)
        save("heimdall-loki-pr.sarif", heimdall.to_sarif(pr_gate))
        (reports / "heimdall-loki-pr.md").write_text(heimdall.to_markdown(pr_gate, "Heimdall · Loki's pull request"), encoding="utf-8")
        pr_ok = heimdall.passed(pr_gate)
        say(f"   Loki's PR (+loki-pr.tf)    {paint('PASSED', '1;32') if pr_ok else paint('BLOCKED', '1;31')}  "
            f"score {pr_gate['score']}/100 · {len(pr_gate['blocking'])} blocking · opens {len(opened)} new attack path(s)")
        _print_findings([f for f in pr_gate["findings"] if f["law"] != heimdall.PATH_RULE.id], 6)
        _print_paths(opened, 2)

        repo_scan = leaks.scan(root)
        save("leaks-repo.json", repo_scan)
        save("leaks-repo.sarif", leaks.to_sarif(repo_scan))
        say(f"   secret scan of the repo    {repo_scan['files']} files · {len(repo_scan['leaks'])} secrets "
            f"({paint('clean', '1;32') if not repo_scan['leaks'] else paint('LEAKS', '1;31')})")
        summary["gate"] = {"asgard": {"passed": ok, "score": gate["score"], "attack_paths": len(gate["attack_paths"]["findings"])},
                           "loki_pr": {"passed": pr_ok, "score": pr_gate["score"], "findings": len(pr_gate["findings"]),
                                       "blocking": len(pr_gate["blocking"]), "new_attack_paths": len(opened)},
                           "repo_secrets": len(repo_scan["leaks"])}
        if not ok or pr_ok:
            sys.exit("Heimdall's gate did not behave as expected; stopping.")

        # ── Act 2 ──────────────────────────────────────────────────────────
        act(2, "Bifröst", "deploy: terraform apply builds Asgard")
        ws.apply()
        out = ws.outputs()
        state_resources = from_state(ws.state())
        n_tf = len(ws.state().get("values", {}).get("root_module", {}).get("resources", []))
        say(f"   {n_tf} Terraform resources applied: VPC, security groups, KMS key, 2 buckets, CloudTrail, EventBridge")
        say("   detections → Gjallarhorn SNS, the app's EC2 role (with a permissions boundary), the GitHub OIDC deploy role")
        summary["deploy"] = {"resources": n_tf}

        # ── Act 3 ──────────────────────────────────────────────────────────
        act(3, "Freyr", "the workload: normal traffic, and a baseline")
        app = y.instance_credentials(out["app_role_arn"])
        ledger = freyr.work_day(as_(app)("s3"))
        realm.write_json(home.dir("mimir") / "ledger.json", ledger)
        say(f"   freyr-app (EC2 role, temporary credentials, no access key) wrote {len(ledger)} records to {realm.VAULT_BUCKET}")
        hodr = _create_legacy_hodr(y)
        say("   Höðr's IAM user already exists: made by hand in the console 2 years ago (not in Terraform)")
        freyr.hodr_normal_day(as_(hodr))
        say(f"   Höðr worked from the office VPN ({realm.IP_HODR}): his key's normal baseline")
        dotfiles = _push_dotfiles(home, hodr)
        say(paint("   …and in the evening he pushed his dotfiles to a public GitHub repo, ~/.aws/credentials included", "2"))

        # ── Act 4 ──────────────────────────────────────────────────────────
        act(4, "Huginn & Frigg", "posture, drift, and the attack paths before anyone attacks")
        scout = as_(odin_ops(realm.IP_HUGINN, "bifrost-huginn/3.0"))
        live_before = huginn.inventory(scout)
        before = huginn.patrol(scout, state_resources, live=live_before)
        save("huginn-before.json", before)
        say(f"   live posture score {paint(str(before['score']) + '/100', '1;33')} · {len(before['inventory'])} resources · "
            f"{len(before['findings'])} findings · {len(before['drift'])} drift")
        _print_findings(before["findings"], 5)
        for d in before["drift"]:
            say(f"   {sev(d['severity'])} DRIFT       {d['resource']:<30} {d['change']}")
        paths_before = frigg.analyze(live_before)
        save("frigg-before.json", paths_before)
        say(f"   Frigg: {paths_before['principals']} identities · {paths_before['edges']} edges · "
            f"{len(paths_before['paths'])} paths to admin or the crown jewels · {len(paths_before['findings'])} dangerous")
        _print_paths(paths_before["findings"])
        if paths_before["choke_points"]:
            say(f"   choke point: {paint(paths_before['choke_points'][0]['grant'], '1')}")
        say(paint("   The ticket to remove Höðr's legacy user is still in the backlog…", "2"))
        summary["posture_before"] = {"score": before["score"], "findings": len(before["findings"]), "drift": len(before["drift"]),
                                     "attack_paths": len(paths_before["findings"])}

        # ── Act 5 ──────────────────────────────────────────────────────────
        act(5, "Loki", "the attack: a bot scrapes Höðr's public dotfiles")
        stolen, leak = loki.harvest(dotfiles)
        save("leaks-dotfiles.json", leak)
        attack = loki.attack(ep, stolen, out["trail_name"], out["kms_key_id"], leak=leak)
        save("loki.json", {k: v for k, v in attack.items() if k != "credentials"})
        for s in attack["steps"]:
            say(f"   {paint(s['technique'].ljust(10), '35')} {s['tactic']:<21} {s['what'][:96]}")

        # ── Act 6 ──────────────────────────────────────────────────────────
        act(6, "Muninn", "detect: read the audit trail, raise alerts, correlate")
        t_detect = realm.now()
        watch = muninn.watch(y.ratatoskr.recorder.events)
        save("muninn.json", watch)
        for a in watch["alerts"]:
            say(f"   {sev(a['severity'])} {a['detection']} {a['technique']:<10} {a['title']:<52} {paint(a['summary'][:60], '2')}")
        inc = max(watch["incidents"], key=lambda i: (muninn.SEVERITY_ORDER[::-1].index(i["severity"]), len(i["alerts"])))
        first_bad = realm.parse_time(inc["first_seen"])
        mttd = (t_detect - first_bad).total_seconds()
        say(f"   → {paint(inc['id'], '1')} {sev(inc['severity'])} {inc['title']}: {len(inc['alerts'])} alerts, "
            f"identities {', '.join(inc['identities'])}, from {', '.join(i for i in inc['source_ips'] if not realm.is_internal(i))}")
        walked = frigg.walked(paths_before, y.ratatoskr.recorder.events)
        for w in walked:
            say(f"   → Frigg's {w['path']} ({w['summary']}) was walked at {w['walked_at'][11:23]}: predicted in Act 4")
        summary["detect"] = {"events": watch["events"], "alerts": len(watch["alerts"]), "incidents": len(watch["incidents"]),
                             "incident": inc["id"], "severity": inc["severity"], "techniques": inc["techniques"],
                             "mttd_seconds": round(mttd, 3), "predicted_paths_walked": walked}

        # ── Act 7 ──────────────────────────────────────────────────────────
        act(7, "Thor", "respond: preserve, contain, repair, verify, eradicate")
        responder = as_(odin_ops(realm.IP_THOR, "bifrost-thor/3.0"))
        pb = thor.Playbook(responder, home)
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
        save("thor.json", response)
        if not contained:
            sys.exit("Containment failed: the attacker's keys still work.")

        # ── Act 8 ──────────────────────────────────────────────────────────
        act(8, "Mimir", "recover: restore the vault from S3 versions")
        rec = mimir.restore(as_(odin_ops(realm.IP_THOR, "bifrost-mimir/3.0"))("s3"), ledger)
        save("mimir.json", rec)
        say(f"   {len(rec['restored'])} objects restored from earlier versions · {len(rec['removed'])} attacker object(s) removed")
        say(f"   SHA-256 verified {rec['verified']}/{rec['objects']} · RPO {rec['rpo_objects_lost']} objects lost · "
            f"RTO {rec['rto_ms']} ms")

        # ── Act 9 ──────────────────────────────────────────────────────────
        act(9, "Gleipnir", "prevent: would the guardrails have stopped it, and break nothing?")
        scps = gleipnir.load()
        attacker_ips = {ip for ip in inc["source_ips"] if not realm.is_internal(ip)}
        proof = gleipnir.replay(list(y.ratatoskr.recorder.events), scps, set(inc["access_keys"]), attacker_ips, inc["alerts"])
        guarded = frigg.Graph(live_before, scps=scps, rcps=gleipnir.load_rcps()).analyze()
        proof["paths_open_without"] = len(paths_before["findings"])
        proof["paths_open_with"] = len(guarded["findings"])
        save("gleipnir.json", proof)
        say(f"   replayed {proof['attack_calls'] + proof['legit_calls']} recorded calls through {len(scps)} SCPs "
            f"(terraform/gleipnir/scp)")
        for g in proof["guardrails"]:
            say(f"   {g['name']:<32} attack calls blocked {g['attack_calls_blocked']:>3} · legitimate calls broken "
                f"{paint(str(g['legit_calls_broken']), '1;32' if g['legit_calls_broken'] == 0 else '1;31')}")
        say(f"   all together: {paint(str(proof['attack_blocked']) + '/' + str(proof['attack_calls']), '1;32')} attack calls blocked "
            f"(let through: {', '.join(proof['attack_let_through']) or 'nothing'}) · "
            f"{paint(str(proof['legit_broken']) + '/' + str(proof['legit_calls']), '1;32')} legitimate calls broken")
        say(f"   Frigg with the guardrails: {proof['paths_open_with']} of {proof['paths_open_without']} dangerous path(s) still open")
        summary["guardrails"] = {k: proof[k] for k in ("attack_calls", "attack_blocked", "legit_calls", "legit_broken",
                                                       "paths_open_without", "paths_open_with")}

        # ── Act 10 ─────────────────────────────────────────────────────────
        act(10, "Huginn", "verify: one more console change, then is Asgard back to its code?")
        mark = len(y.ratatoskr.recorder.events)
        oncall = as_(odin_ops(IP_ONCALL, UA_CONSOLE))
        oncall("ec2").authorize_security_group_ingress(GroupId=out["admin_security_group_id"], IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "debug"}]}])
        t_change = realm.now()
        say(f"   on-call opens SSH to 0.0.0.0/0 on valhalla-admin from the console ({IP_ONCALL}), \"just for a minute\"")
        fresh = list(y.ratatoskr.recorder.events)[mark:]
        realtime = {d.id for d in muninn.DETECTIONS if d.realtime}
        live_alerts = [a.to_dict() for a in muninn.detect(fresh) if a.detection in realtime]
        fixes = []
        for a in live_alerts:
            say(f"   {sev(a['severity'])} {a['detection']} {a['title']} (real-time EventBridge rule) → {a['summary']}")
            fixes += thor.remediate(responder, a, fresh)
        t_fixed = realm.now()
        for f in fixes:
            say(f"   {paint('Remediate'.ljust(9), '1;34')} {f['action']:<44} {f['target']}")
        clickops = {"alerts": live_alerts, "remediations": fixes,
                    "time_to_remediate_seconds": round((t_fixed - t_change).total_seconds(), 3)}
        save("clickops.json", clickops)

        code, drift_plan = ws.drift()
        changes = terraform.changed_resources(drift_plan)
        say(f"   terraform plan -detailed-exitcode → {code} "
            f"({'no drift: live matches code' if code == 0 else f'{len(changes)} resource(s) drifted'})")
        live_after = huginn.inventory(scout)
        after = huginn.patrol(scout, state_resources, live=live_after)
        save("huginn-after.json", after)
        paths_after = frigg.analyze(live_after)
        save("frigg-after.json", paths_after)
        say(f"   live posture score {paint(str(after['score']) + '/100', '1;32')} · {len(after['findings'])} findings · "
            f"{len(after['drift'])} drift · {len(paths_after['findings'])} dangerous attack paths")
        _print_findings(after["findings"])
        summary["posture_after"] = {"score": after["score"], "findings": len(after["findings"]), "drift": len(after["drift"]),
                                    "terraform_exit_code": code, "attack_paths": len(paths_after["findings"])}
        summary["clickops"] = {"alerts": len(live_alerts), "remediated": len(fixes),
                               "time_to_remediate_seconds": clickops["time_to_remediate_seconds"]}
        trail_events = len(y.ratatoskr.recorder.events)

    # ── Act 11 ─────────────────────────────────────────────────────────────
    act(11, "The Norns", "report: postmortem, compliance, evidence")
    capability = {"containment": contained, "restore": rec["all_verified"] and rec["rpo_objects_lost"] == 0,
                  "auto-remediation": bool(fixes) and code == 0, "gate": ok and not pr_ok, "inventory": True,
                  "no-secrets": not repo_scan["leaks"]}
    comp_before = compliance.assess(before, {**capability, "no-drift": not before["drift"],
                                             "no-attack-paths": not paths_before["findings"]}, proof)
    comp_after = compliance.assess(after, {**capability, "no-drift": not after["drift"] and code == 0,
                                           "no-attack-paths": not paths_after["findings"]}, proof)
    save("compliance.json", {"before": comp_before, "after": comp_after})
    (reports / "compliance.md").write_text(compliance.to_markdown(comp_before, comp_after), encoding="utf-8")
    for fw, s in comp_after["summary"].items():
        b = comp_before["summary"][fw]
        say(f"   {fw:<28} {b['passed']}/{b['automated']} → {paint(str(s['passed']) + '/' + str(s['automated']), '1;32')} "
            f"automated controls passing ({s['manual']} manual)")
    summary.update({
        "finished": realm.iso(),
        "duration_seconds": round(time.perf_counter() - t_start, 1),
        "contained": contained,
        "recovery": {"restored": len(rec["restored"]), "verified": rec["verified"], "objects": rec["objects"],
                     "rpo_objects_lost": rec["rpo_objects_lost"], "rto_ms": rec["rto_ms"]},
        "time_to_contain_seconds": response["time_to_contain_seconds"],
        "trail_events": trail_events,
        "compliance": comp_after["summary"],
    })
    save("summary.json", summary)
    write_reports(reports)
    pack = compliance.evidence_pack(reports, [home.trail_file, Path(evidence["file"])])
    say(f"   evidence pack: {len(pack['files'])} files hashed · manifest sha256 {pack['pack_sha256'][:16]}…")
    say(f"   {reports / 'postmortem.md'}")
    say(f"   {reports / 'dashboard.html'}  ← open this: Hliðskjálf, Odin's high seat")
    say(paint(f"\n  Saga complete in {summary['duration_seconds']} s. Asgard stands.\n", "1;32"))
    return summary


REPORTS = ["summary", "heimdall-asgard", "heimdall-loki-pr", "leaks-repo", "leaks-dotfiles", "huginn-before",
           "frigg-before", "loki", "muninn", "thor", "mimir", "gleipnir", "clickops", "huginn-after", "frigg-after",
           "compliance"]


def write_reports(reports: Path) -> None:
    """Render postmortem.md and the dashboard (dashboard.html, and index.html so the
    folder opens on it) from the JSON a saga run saved."""
    r = {name: realm.read_json(reports / f"{name}.json") for name in REPORTS}
    (reports / "postmortem.md").write_text(hlidskjalf.postmortem(r), encoding="utf-8")
    html = hlidskjalf.render(r)
    for name in ("dashboard.html", "index.html"):
        (reports / name).write_text(html, encoding="utf-8")

"""bifrost: command line.

    bifrost saga                       the whole story, end to end (needs terraform)
    bifrost gate terraform/asgard      Heimdall on a Terraform folder (plans it against the local AWS)
    bifrost gate --plan plan.json      Heimdall on a real `terraform show -json` plan
    bifrost muninn trail/*.json        Muninn on a real CloudTrail export
    bifrost huginn --live              Huginn read-only on a real AWS account (your AWS credentials)
    bifrost leaks .                    secret scan a folder (SARIF for GitHub code scanning)
    bifrost paths --plan plan.json     Frigg: attack paths in a Terraform plan (or --live for an account)
    bifrost guardrails trail/*.json    Gleipnir: replay CloudTrail through the SCPs (impact + attack stopped)
    bifrost report                     re-render the dashboard from the last saga's JSON
    bifrost verify-evidence            re-hash the last run's evidence pack
    bifrost laws                       list Tyr's laws, Muninn's detections, the guardrails and the scenarios
    bifrost ragnarok                   detonate the attack scenarios and score every control layer
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path

from . import __version__, compliance, frigg, gjallarhorn, gleipnir, heimdall, huginn, leaks, muninn, realm, saga, terraform, tyr
from .model import from_plan
from .realm import paint, say, sev


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass


def cmd_saga(args) -> int:
    summary = saga.run(realm.Home.at(args.home))
    ok = (summary["contained"] and summary["recovery"]["rpo_objects_lost"] == 0
          and summary["posture_after"]["drift"] == 0 and summary["posture_after"]["terraform_exit_code"] == 0
          and summary["posture_after"]["attack_paths"] == 0 and summary["guardrails"]["legit_broken"] == 0)
    return 0 if ok else 1


def _emit(report: dict, args, title: str) -> int:
    delta = None
    if getattr(args, "base", None):
        delta = heimdall.diff(realm.read_json(Path(args.base)), report)
        report["diff"] = {k: len(v) for k, v in delta.items()}
    # everything below leaves the runner (a PR comment, code scanning, the job page): no secret goes with it
    clean = lambda text: leaks.scrub(text)[0]  # noqa: E731

    def write(path: str, text: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(clean(text), encoding="utf-8")

    if getattr(args, "json", None):
        write(args.json, json.dumps(report, indent=2, default=str))
    if getattr(args, "comment", None):
        write(args.comment, heimdall.to_comment(report, delta, args.fail_on))
    if args.sarif:
        write(args.sarif, json.dumps(heimdall.to_sarif(report), indent=2, default=str))
    md = clean(heimdall.to_markdown(report, title, args.fail_on))
    if args.markdown:
        write(args.markdown, md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    ok = heimdall.passed(report, args.fail_on)
    if delta is not None:
        # on a pull request, block on what the change ADDS; pre-existing debt is reported, not blocking
        ok = not any(tyr.SEVERITY_ORDER.index(f["severity"]) <= tyr.SEVERITY_ORDER.index(args.fail_on)
                     for f in delta["new_findings"])
        say(f"compared with the base: {len(delta['new_findings'])} new finding(s), {len(delta['fixed_findings'])} fixed, "
            f"{len(delta['new_paths'])} new attack path(s)")
    say(f"{title}: {paint('PASSED', '1;32') if ok else paint('BLOCKED', '1;31')} · score {report['score']}/100 · "
        f"{len(report['findings'])} findings")
    for f in report["findings"]:
        where = f" ({f['file']}:{f['line']})" if f.get("file") else ""
        say(clean(f"  {sev(f['severity'])} {f['law']:<11} {f['address']}: {f['message']}{where}"))
    return 0 if ok else 1


SKIP_COPY = {".git", ".terraform"}


def _copy_module(folder: Path, work: Path) -> None:
    """Copy a Terraform folder into the gate's workspace: regular files only. Links are never followed
    (Gjallarhorn has already refused any), and old state or plans stay behind."""
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder)
        if any(part in SKIP_COPY for part in rel.parts) or path.is_symlink() or not path.is_file():
            continue
        if path.name.endswith((".tfstate", ".tfstate.backup", ".tfplan")):
            continue
        dest = work / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(path.read_bytes())


def cmd_gate(args) -> int:
    if args.plan:
        report = heimdall.scan_plan(realm.read_json(Path(args.plan)))
        return _emit(report, args, f"Heimdall · {args.plan}")
    if not args.folders:
        sys.exit("give one or more Terraform folders, or --plan plan.json")
    import shutil

    allowed = tuple(dict.fromkeys([*gjallarhorn.ALLOWED_PROVIDERS, *(a.lower() for a in args.allow_provider or [])]))
    folders = [Path(f).resolve() for f in args.folders]
    labels = [f.relative_to(Path.cwd()).as_posix() if f.is_relative_to(Path.cwd()) else f.name for f in folders]
    title = f"Heimdall · {' + '.join(args.folders)}"

    # 1. Gjallarhorn reads the change before anything runs, local modules it calls included.
    #    A blocking finding means nothing is planned.
    root = Path(args.repo_root).resolve() if args.repo_root else gjallarhorn.find_root(folders[0])
    if not all(f.is_relative_to(root) for f in folders):
        sys.exit(f"every folder must be inside the repository root {root}")
    modules, module_hits = gjallarhorn.local_modules(folders, root)
    mod_labels = [m.relative_to(root).as_posix() for m in modules]
    result = gjallarhorn.merge(
        [gjallarhorn.inspect(f, allowed, label) for f, label in zip(folders, labels, strict=True)]
        + [gjallarhorn.inspect(m, allowed, label, root_module=False) for m, label in zip(modules, mod_labels, strict=True)]
        + [{"files": 0, "allowed_providers": list(allowed), "hits": [h.__dict__ for h in module_hits],
            "blocked": any(h.law in gjallarhorn.BLOCKING for h in module_hits)}])
    if modules:
        say(f"Gjallarhorn: {len(modules)} shared local module(s) called: {', '.join(mod_labels)}")
    say(f"Gjallarhorn: {result['files']} Terraform file(s) read · {len(result['hits'])} finding(s)"
        f"{' · REFUSED to plan' if result['blocked'] else ''}")
    if result["blocked"]:
        return _emit(heimdall.refused(result), args, title)
    if not terraform.available():
        sys.exit("terraform is not on PATH")

    from .emulator import Yggdrasil

    home = realm.Home.at(args.home)
    with Yggdrasil(home) as y:
        work = home.root / "workspaces" / "gate"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        # the repository's layout is kept, so "../modules/x" still resolves from the planned folder
        plan_dir = work / folders[0].relative_to(root)
        plan_dir.mkdir(parents=True, exist_ok=True)
        for folder in folders:
            _copy_module(folder, plan_dir)
        for module in modules:
            _copy_module(module, work / module.relative_to(root))
        terraform.emulator_overrides(plan_dir, y.endpoint)
        ws = terraform.Workspace(plan_dir, home, "gate", y.endpoint, y.odin, allowed)
        ws.init()
        # 2. init downloaded remote modules: they're code too, and get the same reading
        downloaded = home.dir("terraform", ".gate") / "modules"
        if downloaded.exists():
            fetched = gjallarhorn.inspect(downloaded, allowed, "(downloaded modules)", root_module=False)
            result = gjallarhorn.merge([result, fetched])
            if fetched["blocked"]:
                say("Gjallarhorn: a downloaded module would run, call out or read outside its folder · REFUSED to plan")
                return _emit(heimdall.refused(result), args, title)
        report = heimdall.scan_plan(ws.plan(), list(zip([*folders, *modules], [*labels, *mod_labels], strict=True)))
    return _emit(heimdall.add_warnings(report, result), args, title)


def _policies(paths: list[str] | None) -> list[tuple[str, dict]]:
    """Policy documents from files or folders of *.json, labelled by file name."""
    out = []
    for raw in paths or []:
        path = Path(raw)
        for f in sorted(path.glob("*.json")) if path.is_dir() else [path]:
            out.append((f.stem, realm.read_json(f)))
    return out


def cmd_why(args) -> int:
    from . import forseti

    if args.event:
        try:
            req = gleipnir.to_request(realm.read_json(Path(args.event)))
        except (OSError, ValueError) as e:
            sys.exit(f"can't read {args.event} as a CloudTrail record: {e}")
        if req is None:
            sys.exit("that CloudTrail record is from an AWS service or anonymous: no IAM decision to explain")
    else:
        if not (args.action and args.principal):
            sys.exit("give ACTION and --principal (or --event record.json)")
        ctx = dict(kv.split("=", 1) for kv in args.context or [])
        req = forseti.Request(args.principal, args.action, args.resource or "*", ctx)
    identity, boundary = _policies(args.identity), None
    if args.plan:
        found = [p for p in frigg.principals(from_plan(realm.read_json(Path(args.plan))))[0]
                 if req.principal in (p.id, p.name) or forseti.role_of_session(req.principal) == p.id]
        if not found:
            sys.exit(f"{req.principal} is not an IAM user or role in that plan")
        identity += found[0].policies
        boundary = found[0].boundary
        if not req.principal.startswith("arn:"):
            req = forseti.Request(found[0].id, req.action, req.resource, req.context)
    if args.boundary:
        boundary = realm.read_json(Path(args.boundary))
    scps = _policies(args.scp) if args.scp else None
    rcps = _policies(args.rcp)
    if not args.event:
        # what every real request carries (as in a CloudTrail replay); --context overrides any of it
        account = req.principal.split(":")[4] if req.principal.count(":") >= 5 else realm.ACCOUNT_ID
        ctx = {"aws:PrincipalArn": req.principal, "aws:PrincipalAccount": account, "aws:RequestedRegion": realm.REGION,
               "aws:SecureTransport": "true", "aws:ViaAWSService": "false", "aws:PrincipalIsAWSService": "false",
               "aws:ResourceOrgID": realm.ORG_ID, **({"aws:PrincipalOrgID": realm.ORG_ID} if account == realm.ACCOUNT_ID else {})}
        req = forseti.Request(req.principal, req.action, req.resource, {**ctx, **req.context})
    if args.guardrails:
        scps = [gleipnir.FULL_AWS_ACCESS, *(scps or []), *gleipnir.load()]
        rcps += gleipnir.load_rcps()
    result = forseti.explain(req, identity=identity, resource=_policies(args.resource_policy), boundary=boundary,
                             scps=scps, session=realm.read_json(Path(args.session)) if args.session else None, rcps=rcps)
    if args.json:
        realm.write_json(Path(args.json), result)
    d = result["decision"]
    say(f"{paint(req.action, '1')} on {req.resource}\n  by {req.principal}")
    say(f"\n{paint('ALLOWED', '1;32') if d['allowed'] else paint('DENIED', '1;31')} ({d['effect']}): {d['reason']}\n")
    for n, row in enumerate(result["layers"], start=1):
        if not row["present"]:
            say(paint(f"  {n} {row['title']:<26} not in play", "2"))
            continue
        bits = [f"{row['statements']} statement(s)"]
        bits += [f"Deny: {x}" for x in row["denies"]] + [f"Allow: {x}" for x in row["allows"][:3]]
        if not row["denies"] and not row["allows"]:
            bits.append("nothing matches")
        say(f"  {n} {row['title']:<26} " + " · ".join(bits))
    if d["statement"]:
        say(f"\nDeciding statement: {paint(d['statement'], '1')}")
    return 0 if d["allowed"] else 1


def cmd_rightsize(args) -> int:
    from . import vidarr

    if args.plan:
        resources = from_plan(realm.read_json(Path(args.plan)))
    else:
        import boto3

        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        resources = huginn.inventory(lambda svc: session.client(svc))
    events = muninn.load(args.trail)
    res = vidarr.rightsize(resources, args.name, events)
    say(f"Víðarr · {res['name']}: {res['calls']} allowed call(s) in the trail · "
        f"{len(res['unused'])} of {len(res['granted'])} granted action pattern(s) never used")
    for a in res["unused"]:
        say(f"  unused  {a}")
    say(f"  advice  {res['advice']}")
    if res["legit_broken"]:
        say(paint(f"  the minimal policy would break {len(res['legit_broken'])} call(s): {res['legit_broken'][:3]}", "1;31"))
    else:
        say(f"  proof   replayed all {res['calls']} call(s) against the minimal policy: 0 broken")
    if res["paths_before"]:
        say(f"  paths   {len(res['paths_before'])} critical/high attack path(s) from it → {len(res['paths_after'])} after the cut")
    if res["policy"]:
        say(json.dumps(res["policy"], indent=2))
    if args.out:
        realm.write_json(Path(args.out), res)
    return 0


def cmd_init(args) -> int:
    from . import init

    out = Path(args.out)
    if out.exists() and not args.force:
        sys.exit(f"{out} already exists (--force to overwrite)")
    version = args.version or __version__
    sha = args.sha or init.release_sha(version)
    if not sha:
        sys.exit(f"couldn't look up the commit of release v{version} (offline?): pass --sha <full commit SHA>")
    try:
        text = init.workflow(args.paths, sha, version, args.fail_on)
    except ValueError as exc:
        sys.exit(str(exc))
    missing = [p for p in args.paths if not Path(p).is_dir()]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    say(f"wrote {out}: Heimdall on {', '.join(args.paths)}, pinned to {sha[:12]} (v{version})")
    if missing:
        say(paint(f"  note: no folder {', '.join(missing)} here yet", "33"))
    say("  commit it, open a pull request, and the gate comments on it")
    return 0


def cmd_horn(args) -> int:
    allowed = tuple(dict.fromkeys([*gjallarhorn.ALLOWED_PROVIDERS, *(a.lower() for a in args.allow_provider or [])]))
    # pre-commit passes changed files: check each one's folder as a root module (nested folders once)
    roots = sorted({(Path(f) if Path(f).is_dir() else Path(f).parent).resolve() for f in args.folders})
    roots = [r for r in roots if not any(o != r and r.is_relative_to(o) for o in roots)]
    label = lambda r: r.relative_to(Path.cwd()).as_posix() if r.is_relative_to(Path.cwd()) else r.name  # noqa: E731
    repo = gjallarhorn.find_root(roots[0]) if roots else Path.cwd()
    modules, module_hits = gjallarhorn.local_modules(roots, repo) if roots else ([], [])
    result = gjallarhorn.merge(
        [gjallarhorn.inspect(r, allowed, label(r)) for r in roots]
        + [gjallarhorn.inspect(m, allowed, label(m), root_module=False) for m in modules]
        + [{"files": 0, "allowed_providers": list(allowed), "hits": [h.__dict__ for h in module_hits],
            "blocked": any(h.law in gjallarhorn.BLOCKING for h in module_hits)}])
    say(f"Gjallarhorn: {result['files']} Terraform file(s) · {len(result['hits'])} finding(s)"
        f"{' · would REFUSE to plan' if result['blocked'] else ''}")
    for f in gjallarhorn.findings(result):
        say(leaks.scrub(f"  {sev(f['severity'])} {f['law']}  {f['file']}:{f['line']}  {f['message']}")[0])
    return 1 if result["blocked"] else 0


def cmd_drill(args) -> int:
    from . import drill

    result = drill.run()
    score = f"{result['stopped']}/{result['ran']}"
    say(f"Gjallarhorn drill: {paint(score, '1')} hostile pull requests stopped"
        + (f" ({len(result['skipped'])} skipped here)" if result["skipped"] else ""))
    for c in result["cases"]:
        mark = paint("skip", "2") if c["skipped"] else paint("STOPPED", "1;32") if c["stopped"] else paint("THROUGH", "1;31")
        say(f"  {mark:<18} {c['id']} {c['title']}  ·  {c['detail']}")
    if args.out:
        out = Path(args.out)
        realm.write_json(out / "drill.json", result)
        (out / "drill.md").write_text(drill.to_markdown(result), encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(drill.to_markdown(result))
    through = result["ran"] - result["stopped"]
    return 1 if through or (args.require_all and result["skipped"]) else 0


def cmd_einherjar(args) -> int:
    from . import einherjar

    result = einherjar.run()
    s, cat = result["summary"], result["catalogue"]
    say(paint(f"Einherjar: Frigg against pathfinding.cloud @{cat['commit'][:7]}", "1"))
    say(f"  {paint(str(s['found']) + '/' + str(s['paths']), '1')} catalogued escalation paths found "
        f"({s['found_scoped']} with least-privilege grants) · {s['false_positives']} false positives in {s['negatives']} twins")
    for name, c in sorted(result["by_category"].items()):
        say(f"  {name:<18} {c['found']}/{c['paths']}")
    for r in result["paths"]:
        bad = [n["what"] for n in r["negatives"] if n["flagged"]]
        if r["status"] != "found" or bad or args.verbose:
            mark = paint("found", "32") if r["status"] == "found" else paint(r["status"], "1;31")
            say(f"  {mark:<14} {r['id']:<20} {r['detail']}" + (paint(f"  twins flagged: {'; '.join(bad)}", "1;31") if bad else ""))
    if args.out:
        out = Path(args.out)
        realm.write_json(out / "einherjar.json", result)
        (out / "einherjar.md").write_text(einherjar.to_markdown(result), encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(einherjar.to_markdown(result))
    return 1 if s["found"] < args.min_found or s["false_positives"] > args.max_false_positives else 0


def cmd_valkyrie(args) -> int:
    from . import valkyrie

    result = valkyrie.run()
    s, src = result["summary"], result["source"]
    say(paint(f"Valkyrie: Muninn against Stratus Red Team's recordings @{src['commit'][:7]}", "1"))
    say(f"  {paint(str(s['recognized']) + '/' + str(s['recordings']), '1')} recorded attacks recognized for what they are "
        f"({s['newcomer_only']} more only as a stranger's key) · {s['false_positives']} false positives in {s['twins']} twins")
    for name, c in sorted(result["by_tactic"].items()):
        say(f"  {name:<22} {c['recognized']}/{c['recordings']}")
    for r in result["techniques"]:
        bad = [t["what"] for t in r["twins"] if t["flagged"]]
        if bad or args.verbose or r["status"] in ("missed", "newcomer"):
            mark = paint(r["status"], "32" if r["status"] == "recognized" else "2" if r["status"] == "no recording" else "1;31")
            say(f"  {mark:<20} {r['id']:<64} {', '.join(r['by'])}" + (paint(f"  twins flagged: {'; '.join(bad)}", "1;31") if bad else ""))
    if args.out:
        out = Path(args.out)
        realm.write_json(out / "valkyrie.json", result)
        (out / "valkyrie.md").write_text(valkyrie.to_markdown(result), encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(valkyrie.to_markdown(result))
    return 1 if s["recognized"] < args.min_recognized or s["false_positives"] > args.max_false_positives else 0


def _site(args) -> muninn.Site | None:
    """The environment a trail belongs to; Asgard's defaults when nothing is said."""
    if not (args.network or args.trusted_account or args.pipeline or args.crown_jewels):
        return None
    where = muninn.Site(accounts=set(args.trusted_account or []), pipeline=args.pipeline or [])
    try:
        where.networks += [ipaddress.ip_network(n, strict=False) for n in args.network or []]
    except ValueError as err:
        sys.exit(f"--network: {err}")
    where.crown_jewels |= set(args.crown_jewels or [])
    return where


def cmd_muninn(args) -> int:
    if missing := [f for f in args.files if not Path(f).exists()]:
        sys.exit(f"no such file or folder: {', '.join(missing)}")
    result = muninn.watch(muninn.load(args.files), _site(args))
    say(f"Muninn read {result['events']} CloudTrail records: {len(result['alerts'])} alerts, {len(result['incidents'])} incidents")
    for note in result["notes"]:
        say(paint(f"  note: {note}", "33"))
    for inc in result["incidents"]:
        say(f"\n{paint(inc['id'], '1')} {sev(inc['severity'])}{inc['title']}  ({inc['first_seen']} → {inc['last_seen']})")
        for a in inc["alerts"]:
            say(f"  {sev(a['severity'])} {a['detection']} {a['technique']:<10} {a['summary']}")
    if args.out:
        realm.write_json(Path(args.out), result)
    if args.ocsf:
        realm.write_json(Path(args.ocsf), muninn.to_ocsf(result["alerts"], __version__))
        say(f"OCSF: {len(result['alerts'])} Detection Finding(s) → {args.ocsf}")
    return 1 if any(i["severity"] in ("critical", "high") for i in result["incidents"]) else 0


def cmd_huginn(args) -> int:
    import boto3

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    report = huginn.patrol(lambda svc: session.client(svc), [])
    report.pop("drift")  # no Terraform state given: drift would list everything as unmanaged
    say(f"Huginn: posture score {report['score']}/100 · {len(report['inventory'])} resources · {len(report['findings'])} findings")
    for f in report["findings"]:
        say(f"  {sev(f['severity'])} {f['law']:<11} {f['resource']}: {f['message']}")
    if args.out:
        realm.write_json(Path(args.out), report)
    return 0


def cmd_leaks(args) -> int:
    report = leaks.scan(Path(args.folder))
    if args.sarif:
        realm.write_json(Path(args.sarif), leaks.to_sarif(report))
    say(f"Heimdall secrets: {report['files']} files scanned · {len(report['leaks'])} secrets")
    for x in report["leaks"]:
        say(f"  {sev(x['severity'])} {x['rule']:<13} {x['file']}:{x['line']}  {x['title']} {x['preview']}")
    return 1 if report["leaks"] else 0


def cmd_paths(args) -> int:
    if args.plan:
        resources = from_plan(realm.read_json(Path(args.plan)))
    elif args.live:
        import boto3

        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        resources = huginn.inventory(lambda svc: session.client(svc))
    else:
        sys.exit("give --plan plan.json or --live")
    scps = gleipnir.load() if args.with_guardrails else None
    report = frigg.Graph(resources, scps=scps, rcps=gleipnir.load_rcps() if args.with_guardrails else None).analyze()
    say(f"Frigg: {report['principals']} identities · {report['edges']} edges · {len(report['paths'])} paths · "
        f"{len(report['findings'])} dangerous")
    for p in report["paths"]:
        say(f"  {sev(p['severity'] if p['severity'] in ('critical', 'high') else 'low')} {p['entry']}: {p['summary']}")
        for h in p["hops"]:
            say(paint(f"      via {h['via']} ({h['technique']}) granted by {h['grant']}", "2"))
    if args.out:
        realm.write_json(Path(args.out), report)
    return 1 if report["findings"] else 0


def cmd_guardrails(args) -> int:
    scps = gleipnir.load(Path(args.scp_dir) if args.scp_dir else None)
    for name, doc in scps:
        if gleipnir.size(doc) > gleipnir.SCP_SIZE_LIMIT:
            say(f"  {name}: {gleipnir.size(doc)} characters, over the {gleipnir.SCP_SIZE_LIMIT} SCP limit")
            return 1
    events = muninn.load(args.files)
    attack_keys = set(args.attacker_key or [])
    attack_ips = set(args.attacker_ip or [])
    result = gleipnir.replay(events, scps, attack_keys, attack_ips)
    say(f"Gleipnir: {len(events)} CloudTrail records through {len(scps)} SCPs")
    for g in result["guardrails"]:
        say(f"  {g['name']:<34} attack calls blocked {g['attack_calls_blocked']:>4} · legitimate calls broken {g['legit_calls_broken']:>4}")
        for b in g["broken"]:
            say(paint(f"      would break: {b['action']} by {b['who']} at {b['time']}", "33"))
    say(f"  all together: {result['attack_blocked']}/{result['attack_calls']} attack calls blocked · "
        f"{result['legit_broken']}/{result['legit_calls']} legitimate calls broken")
    if args.out:
        realm.write_json(Path(args.out), result)
    return 1 if result["legit_broken"] else 0


def cmd_verify_evidence(args) -> int:
    home = realm.Home.at(args.home)
    problems = compliance.verify_pack(home.reports, [home.dir("trail"), home.dir("evidence")])
    if problems:
        for p in problems:
            say(f"  {paint('TAMPERED', '1;31')} {p}")
        return 1
    manifest = realm.read_json(home.reports / compliance.MANIFEST)
    say(f"evidence pack intact: {len(manifest['files'])} files · sha256 {manifest['pack_sha256']}")
    return 0


def cmd_report(args) -> int:
    reports = realm.Home.at(args.home).reports
    saga.write_reports(reports)
    say(f"wrote {reports / 'postmortem.md'} and {reports / 'dashboard.html'}")
    return 0


def cmd_ragnarok(args) -> int:
    from . import ragnarok

    if not terraform.available():
        sys.exit("terraform is not on PATH")
    home = realm.Home.at(args.home)
    say(paint("ᚱ Ragnarök: detonating every attack scenario against a fresh Asgard…", "1"))
    report = ragnarok.simulate(home)
    from . import drill

    report["drill"] = drill.run()  # the same scorecard shows the attacks on the gate itself
    from . import einherjar

    report["einherjar"] = einherjar.run()  # and Frigg against an outside answer key
    from . import valkyrie

    report["valkyrie"] = valkyrie.run()  # and Muninn against recordings of real attacks
    files = ragnarok.write(report, Path(args.out) if args.out else home.reports)
    cur, base = report["current"]["summary"], report["baseline"]["summary"]
    n = cur["scenarios"]
    for b, c in zip(report["baseline"]["scenarios"], report["current"]["scenarios"], strict=True):
        say(f"  {c['id']} {c['name']:<56} predict {c['predict']['verdict']:<8} "
            f"prevent {'step ' + str(c['prevented_at']) if c['prevented'] else paint('no', '31'):<8} "
            f"detect {'step ' + str(c['detected_at']) if c['detected'] else paint('no', '31')}"
            + paint(f"   (v3.0: prevent {'yes' if b['prevented'] else 'no'}, detect {'yes' if b['detected'] else 'no'})", "2"))
    for label, k in (("predicted", "predicted"), ("prevented", "prevented"), ("detected", "detected"),
                     ("detected before objective", "detected_before_objective")):
        say(f"  {label:<27} {paint(f'{cur[k]}/{n}', '1;32')}   (v3.0 controls: {base[k]}/{n})")
    say(f"  false positives {cur['false_positives']} · benign calls broken {cur['benign_broken']}/{cur['benign_events']}")
    lp = report.get("least_privilege") or []
    say(f"  Víðarr: {sum(x['prevented'] for x in lp)}/{len(lp)} attacks stopped by least privilege alone · "
        f"{sum(len(x['legit_broken']) for x in lp)} legitimate calls broken")
    say(f"  Gjallarhorn drill: {report['drill']['stopped']}/{report['drill']['ran']} hostile pull requests stopped")
    ej = report["einherjar"]["summary"]
    say(f"  Einherjar: {ej['found']}/{ej['paths']} pathfinding.cloud escalation paths found · "
        f"{ej['false_positives']} false positives in {ej['negatives']} twins")
    vk = report["valkyrie"]["summary"]
    say(f"  Valkyrie: {vk['recognized']}/{vk['recordings']} recorded Stratus Red Team attacks recognized · "
        f"{vk['false_positives']} false positives in {vk['twins']} twins")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(ragnarok.to_markdown(report))
    fails = ragnarok.gate(report, args.min_prevented, args.min_detected, args.max_false_positives, args.max_benign_broken)
    for f in fails:
        say(paint(f"  GATE: {f}", "1;31"))
    say(f"  scorecard: {files[2]}")
    return 1 if fails else 0


def cmd_laws(_args) -> int:
    say(paint("Tyr's laws (checked on Terraform plans by Heimdall and on the live account by Huginn)", "1"))
    for lw in tyr.catalog():
        scope = " (live only)" if lw["live_only"] else ""
        say(f"  {sev(lw['severity'])} {lw['id']:<11} {lw['control']:<16} {lw['csf']:<8} {lw['title']}{scope}")
    lw = heimdall.PATH_RULE
    say(f"  {sev(lw.severity)} {lw.id:<11} {'(Frigg)':<16} {lw.csf:<8} {lw.title}")
    say(paint("\nMuninn's detections (run on CloudTrail records)", "1"))
    for d in muninn.DETECTIONS:
        rt = " (+ real-time EventBridge rule)" if d.realtime else ""
        say(f"  {sev(d.severity)} {d.id:<7} {d.technique:<10} {d.tactic:<21} {d.title}{rt}")
    say(paint("\nGleipnir's guardrails (SCPs in terraform/gleipnir/scp)", "1"))
    for name, doc in gleipnir.load():
        say(f"  {name:<37} {len(doc['Statement'])} statement(s) · {gleipnir.size(doc)}/{gleipnir.SCP_SIZE_LIMIT} chars")
    say(paint("\nResource control policies (terraform/gleipnir/rcp): bind the resource, even for outside accounts", "1"))
    for name, doc in gleipnir.load_rcps():
        say(f"  {name:<37} {len(doc['Statement'])} statement(s) · {gleipnir.size(doc)}/{gleipnir.SCP_SIZE_LIMIT} chars")
    from . import ragnarok

    say(paint("\nRagnarök's attack scenarios (bifrost ragnarok)", "1"))
    for sc in ragnarok.SCENARIOS:
        say(f"  {sc.id}  {sc.name:<55} {' → '.join(st.technique for st in sc.steps)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    p = argparse.ArgumentParser(prog="bifrost", description="A cloud security pipeline for AWS, told as a Norse saga.")
    p.add_argument("--version", action="version", version=f"bifrost {__version__}")
    p.add_argument("--home", help="runtime folder (default ./runtime)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("saga", help="run the whole story end to end").set_defaults(fn=cmd_saga)

    g = sub.add_parser("gate", help="Heimdall: scan Terraform before deploy")
    g.add_argument("folders", nargs="*", help="Terraform folders to plan together (like a PR branch)")
    g.add_argument("--plan", help="scan a `terraform show -json` plan file instead")
    g.add_argument("--sarif", help="write SARIF (GitHub code scanning) here")
    g.add_argument("--markdown", help="write a Markdown summary here")
    g.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low"])
    g.add_argument("--json", help="write the full report as JSON (use as --base for the next run)")
    g.add_argument("--base", help="report JSON of the base branch: show and block on only what this change adds")
    g.add_argument("--comment", help="write a pull-request comment (markdown) here")
    g.add_argument("--allow-provider", action="append", metavar="NAMESPACE/NAME",
                   help="also allow this provider (e.g. hashicorp/http); repeatable")
    g.add_argument("--repo-root", help="where local modules may live (default: the folder's repository)")
    g.set_defaults(fn=cmd_gate)

    w = sub.add_parser("why", help="Forseti: explain an allow or a deny, layer by layer, and name the deciding statement")
    w.add_argument("action", nargs="?", help="e.g. s3:GetObject")
    w.add_argument("resource", nargs="?", help="resource ARN (default *)")
    w.add_argument("--principal", help="caller ARN (or an IAM user/role name with --plan)")
    w.add_argument("--event", help="a CloudTrail record (JSON): explain that call")
    w.add_argument("--plan", help="take the principal's identity policies and boundary from a terraform show -json plan")
    w.add_argument("--identity", action="append", help="identity policy file or folder; repeatable")
    w.add_argument("--boundary", help="permissions boundary policy file")
    w.add_argument("--session", help="session policy file")
    w.add_argument("--resource-policy", action="append", help="resource policy (bucket policy, trust policy, ...)")
    w.add_argument("--scp", action="append", help="SCP file or folder; repeatable (include FullAWSAccess yourself)")
    w.add_argument("--rcp", action="append", help="RCP file or folder; repeatable")
    w.add_argument("--guardrails", action="store_true", help="add Gleipnir's SCPs and RCP (and FullAWSAccess)")
    w.add_argument("--context", action="append", metavar="KEY=VALUE", help="condition key, e.g. aws:SourceIp=10.0.0.1 (region, account, org default to Asgard)")
    w.add_argument("--json", help="write the explanation as JSON here")
    w.set_defaults(fn=cmd_why)

    rs = sub.add_parser("rightsize", help="Víðarr: the minimal policy an identity needs, proved against its real calls")
    rs.add_argument("name", help="IAM user or role name")
    rs.add_argument("--trail", nargs="+", required=True, help="CloudTrail files (.json / .json.gz / .jsonl)")
    src = rs.add_mutually_exclusive_group(required=True)
    src.add_argument("--plan", help="current policies from a terraform show -json plan")
    src.add_argument("--live", action="store_true", help="current policies from the AWS account (read-only)")
    rs.add_argument("--profile", help="AWS profile for --live")
    rs.add_argument("--out", help="write the result as JSON here")
    rs.set_defaults(fn=cmd_rightsize)

    hn = sub.add_parser("gjallarhorn", help="the gate's pre-plan check alone: no Terraform needed (pre-commit)")
    hn.add_argument("folders", nargs="+", help="Terraform folders, or changed .tf files (pre-commit)")
    hn.add_argument("--allow-provider", action="append", metavar="NAMESPACE/NAME", help="also allow this provider")
    hn.set_defaults(fn=cmd_horn)

    it = sub.add_parser("init", help="write a GitHub workflow that gates this repository's Terraform with Heimdall")
    it.add_argument("paths", nargs="*", default=["terraform"], help="Terraform folder(s) to gate (default: terraform)")
    it.add_argument("--out", default=".github/workflows/heimdall.yml", help="where to write the workflow")
    it.add_argument("--sha", help="pin to this commit (default: looked up from the release tag)")
    it.add_argument("--version", help="release to pin (default: this bifrost's version)")
    it.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low"])
    it.add_argument("--force", action="store_true", help="overwrite an existing workflow")
    it.set_defaults(fn=cmd_init)

    ej = sub.add_parser("einherjar", help="Frigg scored against pathfinding.cloud's catalogue of AWS escalation paths")
    ej.add_argument("--out", help="write einherjar.json and einherjar.md here")
    ej.add_argument("--min-found", type=int, default=0, help="fail below this many paths found (CI)")
    ej.add_argument("--max-false-positives", type=int, default=0, help="fail above this many flagged twins (CI)")
    ej.add_argument("-v", "--verbose", action="store_true", help="list every path, not only misses")
    ej.set_defaults(fn=cmd_einherjar)

    vk = sub.add_parser("valkyrie", help="Valkyrie: score Muninn against real CloudTrail recordings of attacks (Stratus Red Team)")
    vk.add_argument("--out", help="write valkyrie.json and valkyrie.md here")
    vk.add_argument("--min-recognized", type=int, default=0, help="fail if fewer recorded attacks are recognized")
    vk.add_argument("--max-false-positives", type=int, default=0, help="fail on more alerts on innocent twins")
    vk.add_argument("-v", "--verbose", action="store_true", help="list every technique, not only misses")
    vk.set_defaults(fn=cmd_valkyrie)

    d = sub.add_parser("drill", help="Gjallarhorn drill: run hostile pull requests against the gate itself")
    d.add_argument("--out", help="write drill.json and drill.md here")
    d.add_argument("--require-all", action="store_true", help="also fail if any case had to be skipped (CI)")
    d.set_defaults(fn=cmd_drill)

    m = sub.add_parser("muninn", help="Muninn: detect threats in CloudTrail files")
    m.add_argument("files", nargs="+", help="CloudTrail .json / .json.gz / .jsonl files, or a folder of them (a copy of the trail's bucket)")
    m.add_argument("--network", action="append", metavar="CIDR", help="an address range that is yours: office, VPN egress, NAT gateway")
    m.add_argument("--trusted-account", action="append", metavar="ID", help="another AWS account you own; sharing with it is not a leak")
    m.add_argument("--pipeline", action="append", metavar="ARN", help="role or user that deploys, wildcards allowed (default: Terraform from inside)")
    m.add_argument("--crown-jewels", action="append", metavar="BUCKET", help="bucket whose bulk reads and overwrites should alert")
    m.add_argument("--out", help="write alerts and incidents as JSON here")
    m.add_argument("--ocsf", help="write the alerts as OCSF Detection Findings (class 2004) here")
    m.set_defaults(fn=cmd_muninn)

    h = sub.add_parser("huginn", help="Huginn: read-only posture scan of a real AWS account")
    h.add_argument("--live", action="store_true", required=True, help="confirm: use your real AWS credentials (read-only calls)")
    h.add_argument("--profile", help="AWS profile name")
    h.add_argument("--out", help="write the report as JSON here")
    h.set_defaults(fn=cmd_huginn)

    lk = sub.add_parser("leaks", help="Heimdall's hearing: scan a folder for committed secrets")
    lk.add_argument("folder", nargs="?", default=".")
    lk.add_argument("--sarif", help="write SARIF (GitHub code scanning) here")
    lk.set_defaults(fn=cmd_leaks)

    pa = sub.add_parser("paths", help="Frigg: IAM attack paths in a plan or a live account")
    pa.add_argument("--plan", help="a `terraform show -json` plan file")
    pa.add_argument("--live", action="store_true", help="read IAM from a real account (read-only, your credentials)")
    pa.add_argument("--profile", help="AWS profile name (with --live)")
    pa.add_argument("--with-guardrails", action="store_true", help="evaluate with the Gleipnir SCPs in place")
    pa.add_argument("--out", help="write the report as JSON here")
    pa.set_defaults(fn=cmd_paths)

    gr = sub.add_parser("guardrails", help="Gleipnir: replay CloudTrail through the SCPs before rolling them out")
    gr.add_argument("files", nargs="+", help="CloudTrail .json / .json.gz / .jsonl files")
    gr.add_argument("--scp-dir", help="folder of SCP JSON files (default terraform/gleipnir/scp)")
    gr.add_argument("--attacker-key", action="append", help="access key id to count as attack traffic")
    gr.add_argument("--attacker-ip", action="append", help="source IP to count as attack traffic")
    gr.add_argument("--out", help="write the result as JSON here")
    gr.set_defaults(fn=cmd_guardrails)

    rg = sub.add_parser("ragnarok", help="Ragnarök: detonate attack scenarios and score every control layer")
    rg.add_argument("--out", help="where to write ragnarok.json/.md/.html (default: runtime/reports)")
    rg.add_argument("--min-prevented", type=int, default=0, help="fail if fewer scenarios are prevented")
    rg.add_argument("--min-detected", type=int, default=0, help="fail if fewer scenarios are detected")
    rg.add_argument("--max-false-positives", type=int, default=0, help="fail on more false-positive alerts")
    rg.add_argument("--max-benign-broken", type=int, default=0, help="fail if the guardrails break more benign calls")
    rg.set_defaults(fn=cmd_ragnarok)

    sub.add_parser("verify-evidence", help="re-hash the evidence pack of the last saga run").set_defaults(fn=cmd_verify_evidence)
    sub.add_parser("report", help="re-render the dashboard and postmortem from the last saga").set_defaults(fn=cmd_report)
    sub.add_parser("laws", help="list every rule and detection").set_defaults(fn=cmd_laws)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

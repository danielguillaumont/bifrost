"""bifrost: command line.

    bifrost saga                       the whole story, end to end (needs terraform)
    bifrost gate terraform/asgard      Heimdall on a Terraform folder (plans it against the local AWS)
    bifrost gate --plan plan.json      Heimdall on a real `terraform show -json` plan
    bifrost muninn trail/*.json        Muninn on a real CloudTrail export
    bifrost huginn --live              Huginn read-only on a real AWS account (your AWS credentials)
    bifrost report                     re-render the dashboard from the last saga's JSON
    bifrost laws                       list Tyr's laws and Muninn's detections
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, heimdall, huginn, muninn, realm, saga, terraform, tyr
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
          and summary["posture_after"]["drift"] == 0 and summary["posture_after"]["terraform_exit_code"] == 0)
    return 0 if ok else 1


def _emit(report: dict, args, title: str) -> int:
    if args.sarif:
        realm.write_json(Path(args.sarif), heimdall.to_sarif(report))
    md = heimdall.to_markdown(report, title, args.fail_on)
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md)
    ok = heimdall.passed(report, args.fail_on)
    say(f"{title}: {paint('PASSED', '1;32') if ok else paint('BLOCKED', '1;31')} · score {report['score']}/100 · "
        f"{len(report['findings'])} findings")
    for f in report["findings"]:
        where = f" ({f['file']}:{f['line']})" if f.get("file") else ""
        say(f"  {sev(f['severity'])} {f['law']:<11} {f['address']}: {f['message']}{where}")
    return 0 if ok else 1


def cmd_gate(args) -> int:
    if args.plan:
        report = heimdall.scan_plan(realm.read_json(Path(args.plan)))
        return _emit(report, args, f"Heimdall · {args.plan}")
    if not args.folders:
        sys.exit("give one or more Terraform folders, or --plan plan.json")
    if not terraform.available():
        sys.exit("terraform is not on PATH")
    import shutil

    from .emulator import Yggdrasil

    home = realm.Home.at(args.home)
    folders = [Path(f).resolve() for f in args.folders]
    with Yggdrasil(home) as y:
        work = home.root / "workspaces" / "gate"
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        for folder in folders:
            for tf in list(folder.glob("*.tf")) + list(folder.glob(".terraform.lock.hcl")):
                shutil.copy(tf, work / tf.name)
        ws = terraform.Workspace(work, home, "gate", y.endpoint, y.odin)
        ws.init()
        sources = [(f, f.relative_to(Path.cwd()).as_posix() if f.is_relative_to(Path.cwd()) else f.name) for f in folders]
        report = heimdall.scan_plan(ws.plan(), sources)
    return _emit(report, args, f"Heimdall · {' + '.join(args.folders)}")


def cmd_muninn(args) -> int:
    result = muninn.watch(muninn.load(args.files))
    say(f"Muninn read {result['events']} CloudTrail records: {len(result['alerts'])} alerts, {len(result['incidents'])} incidents")
    for inc in result["incidents"]:
        say(f"\n{paint(inc['id'], '1')} {sev(inc['severity'])}{inc['title']}  ({inc['first_seen']} → {inc['last_seen']})")
        for a in inc["alerts"]:
            say(f"  {sev(a['severity'])} {a['detection']} {a['technique']:<10} {a['summary']}")
    if args.out:
        realm.write_json(Path(args.out), result)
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


def cmd_report(args) -> int:
    reports = realm.Home.at(args.home).reports
    saga.write_reports(reports)
    say(f"wrote {reports / 'postmortem.md'} and {reports / 'index.html'}")
    return 0


def cmd_laws(_args) -> int:
    say(paint("Tyr's laws (checked on Terraform plans by Heimdall and on the live account by Huginn)", "1"))
    for lw in tyr.catalog():
        scope = " (live only)" if lw["live_only"] else ""
        say(f"  {sev(lw['severity'])} {lw['id']:<11} {lw['control']:<16} {lw['csf']:<8} {lw['title']}{scope}")
    say(paint("\nMuninn's detections (run on CloudTrail records)", "1"))
    for d in muninn.DETECTIONS:
        rt = " (+ real-time EventBridge rule)" if d.realtime else ""
        say(f"  {sev(d.severity)} {d.id:<7} {d.technique:<10} {d.tactic:<21} {d.title}{rt}")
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
    g.set_defaults(fn=cmd_gate)

    m = sub.add_parser("muninn", help="Muninn: detect threats in CloudTrail files")
    m.add_argument("files", nargs="+", help="CloudTrail .json / .json.gz / .jsonl files")
    m.add_argument("--out", help="write alerts and incidents as JSON here")
    m.set_defaults(fn=cmd_muninn)

    h = sub.add_parser("huginn", help="Huginn: read-only posture scan of a real AWS account")
    h.add_argument("--live", action="store_true", required=True, help="confirm: use your real AWS credentials (read-only calls)")
    h.add_argument("--profile", help="AWS profile name")
    h.add_argument("--out", help="write the report as JSON here")
    h.set_defaults(fn=cmd_huginn)

    sub.add_parser("report", help="re-render the dashboard and postmortem from the last saga").set_defaults(fn=cmd_report)
    sub.add_parser("laws", help="list every rule and detection").set_defaults(fn=cmd_laws)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

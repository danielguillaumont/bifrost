"""bifrost: one command per god. `bifrost demo` runs the whole saga end to end."""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

from . import gjallarhorn, heimdall, hlidskjalf, idunn, midgard, mimir, ravens
from .bridge import Gateway, reconcile
from .common import DICOM_PORT, MLLP_PORT, REPO, banner, c, read_report, realms, write_report


def print_worklist(r) -> dict:
    wl = reconcile(r)
    write_report(r, "worklist", wl)
    colour = {"matched": "green", "orphan study": "yellow", "scheduled": "cyan"}
    for row in wl["rows"]:
        print(f"  {row['accession']}  {row['modality']:<3} {row['description'][:24]:<24} "
              f"{row['instances']:>2} img  {row['patient']}  {c(row['status'], colour[row['status']])}")
    return wl


def demo(args) -> int:
    root = Path(args.home).resolve() if args.home else REPO / "runtime"
    if root.exists() and root.resolve().is_relative_to(REPO):  # only ever reset our own runtime folder
        shutil.rmtree(root, ignore_errors=True)
    r = realms(root)
    host, dport, mport = "127.0.0.1", args.dicom_port, args.mllp_port

    banner("MIDGARD  the hospital", "Synthetic patients, scans (DICOM) and radiology orders (HL7). No real data.")
    made = midgard.forge(r)
    print(f"  Forged {made['studies']} studies ({made['instances']} images) and {made['orders']} HL7 orders")

    with Gateway(r, host, dport, mport):
        banner("BIFRÖST  the bridge opens", f"DICOM SCP {midgard.AE_TITLE}@{host}:{dport}   HL7 MLLP {host}:{mport}")
        e = midgard.echo(host, dport)
        print(f"  C-ECHO  ASGARD answered in {e['ms']} ms")
        for a in midgard.send_orders(r, midgard.exams(late=False), host, mport):
            print(f"  HL7 ORM^O01 {a['accession']} -> ACK {c(a['ack'], 'green' if a['ack'] == 'AA' else 'red')}")
        sent = midgard.send_studies(r, midgard.exams(late=False), host, dport)
        ok = sum(s["status"] == "0x0000" for s in sent)
        print(f"  C-STORE {ok}/{len(sent)} images accepted (status 0x0000)")
        print(c("  Gateway log shows pseudonyms only, e.g. ", "grey")
              + (r.asgard / "gateway.log").read_text(encoding="utf-8").splitlines()[-1].split(" INFO ")[-1][:70])

        banner("ASGARD  the worklist", "Orders matched to studies by accession number")
        print_worklist(r)

        banner("MÍMIR  the nightly backup")
        b = mimir.backup(r)
        print(f"  Restore point {b['created']}: {b['studies']} studies, {b['instances']} images, "
              f"{b['files']} files checksummed")

        time.sleep(1.2)
        late = midgard.exams(late=True)
        midgard.send_orders(r, late, host, mport)
        sent = midgard.send_studies(r, late, host, dport)
        print(f"  ...after the backup, {late[0].name.split('^')[0].title()} arrives: "
              f"{late[0].accession} {late[0].description}, {len(sent)} images stored")
        write_report(r, "worklist", reconcile(r))

        rv = ravens.run(r, host=host, dicom_port=dport, mllp_port=mport)

    hd = heimdall.run(r)
    idunn.run(r)
    gjallarhorn.sound(r, rv, hd)
    mimir.ragnarok(r)
    write_report(r, "worklist", reconcile(r))

    page = hlidskjalf.build(r)
    banner("HLIÐSKJÁLF  Odin's high seat", "One page that shows all nine realms")
    print(f"  {page}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bifrost", description="A tiny cloud PACS on Azure, run by the Norse gods.")
    p.add_argument("--home", help="runtime folder (default: ./runtime)")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="run the whole saga end to end")
    d.add_argument("--dicom-port", type=int, default=DICOM_PORT)
    d.add_argument("--mllp-port", type=int, default=MLLP_PORT)

    g = sub.add_parser("gateway", help="open Bifröst and keep it open (Ctrl+C to close)")
    g.add_argument("--host", default="127.0.0.1")

    s = sub.add_parser("send", help="Midgard sends its orders and studies across Bifröst")
    s.add_argument("--late", action="store_true", help="send the exam that arrives after the backup")

    sub.add_parser("echo", help="DICOM C-ECHO the gateway")
    sub.add_parser("worklist", help="reconcile HL7 orders with DICOM studies")

    h = sub.add_parser("heimdall", help="security and compliance audit of the Azure estate")
    h.add_argument("--estate", type=Path, help="estate JSON (default: estate/asgard-estate.json)")
    h.add_argument("--gate", action="store_true", help="exit 1 if anything critical is found (for CI)")

    rv = sub.add_parser("ravens", help="Huginn and Muninn health patrol")
    rv.add_argument("--estate", type=Path)
    i = sub.add_parser("idunn", help="patch and version compliance, rolling patch plan")
    i.add_argument("--estate", type=Path)

    sub.add_parser("backup", help="take a restore point in Mímir's well")
    sub.add_parser("ragnarok", help="DR drill: destroy Asgard's data, restore, verify")
    sub.add_parser("hlidskjalf", help="build the dashboard from the latest reports")

    args = p.parse_args(argv)
    r = realms(args.home) if args.cmd != "demo" else None

    if args.cmd == "demo":
        return demo(args)
    if args.cmd == "gateway":
        with Gateway(r, args.host):
            print(f"Bifröst open: DICOM {midgard.AE_TITLE}@{args.host}:{DICOM_PORT}, HL7 {args.host}:{MLLP_PORT}. Ctrl+C to close.")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
        return 0
    if args.cmd == "send":
        if not (r.midgard / "dicom").exists():
            midgard.forge(r)
        which = midgard.exams(late=args.late)
        print(midgard.send_orders(r, which, "127.0.0.1", MLLP_PORT))
        print(midgard.send_studies(r, which, "127.0.0.1", DICOM_PORT))
        return 0
    if args.cmd == "echo":
        e = midgard.echo("127.0.0.1", DICOM_PORT)
        print(f"C-ECHO {'OK' if e['ok'] else 'FAILED'} {e['ms'] or ''} ms")
        return 0 if e["ok"] else 1
    if args.cmd == "worklist":
        print_worklist(r)
        return 0
    if args.cmd == "heimdall":
        report = heimdall.run(r, args.estate)
        return 1 if args.gate and report["counts"]["critical"] else 0
    if args.cmd == "ravens":
        ravens.run(r, args.estate)
        return 0
    if args.cmd == "idunn":
        idunn.run(r, args.estate)
        return 0
    if args.cmd == "backup":
        print(mimir.backup(r))
        return 0
    if args.cmd == "ragnarok":
        mimir.ragnarok(r)
        return 0
    if args.cmd == "hlidskjalf":
        rv_report, hd_report = read_report(r, "ravens"), read_report(r, "heimdall")
        if rv_report and hd_report:
            gjallarhorn.sound(r, rv_report, hd_report, quiet=True)
        print(hlidskjalf.build(r))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())

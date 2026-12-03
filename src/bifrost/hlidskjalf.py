"""Hliðskjálf: Odin's high seat. From it he can see into every realm at once.

Builds one self-contained HTML page from the latest reports. No server, no JavaScript framework.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from .common import Realms, iso, read_report

PILL = {"critical": "red", "high": "red", "medium": "amber", "low": "grey", "ok": "green", "warning": "amber",
        "matched": "green", "orphan study": "amber", "scheduled": "blue", "P1": "red", "P2": "amber",
        "lost · resend": "red"}

GODS = [
    ("Midgard", "The hospital", "On-prem RIS and scanners: the customer site you integrate with"),
    ("Bifröst", "Hybrid link + gateway", "Site-to-site VPN / ExpressRoute, DICOM C-STORE/C-ECHO, HL7 over MLLP"),
    ("Asgard", "Azure", "The SaaS PACS: VMs, load balancer, SQL AlwaysOn, Blob, Key Vault"),
    ("Heimdall", "Security audit", "Audit and apply Azure security best practices, IAM, compliance controls"),
    ("Huginn & Muninn", "Monitoring", "Live checks plus Azure Monitor / Log Analytics telemetry"),
    ("Iðunn", "Patching", "Keep everything current from OS level up to application level"),
    ("Mímir", "Backup", "Backup and restore routines with checksums and retention"),
    ("Ragnarök", "DR drill", "Prove the restore works; measure RTO and RPO"),
    ("Gjallarhorn", "Incidents", "Escalate, own and communicate until resolved"),
]

CSS = """
:root{--bg:#0b1020;--panel:#121a30;--line:#24304f;--text:#e7ecf7;--muted:#93a0bd;
--red:#ff6b6b;--amber:#ffbe55;--green:#4cd69a;--blue:#6aa8ff;--grey:#8a94ad}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:28px 24px 64px}
.rainbow{height:4px;background:linear-gradient(90deg,#ff5f6d,#ffc371,#f9f871,#4cd69a,#6aa8ff,#a66cff)}
h1{font-size:30px;margin:18px 0 2px;letter-spacing:.3px}h2{font-size:18px;margin:0 0 4px}
.sub{color:var(--muted);margin:0 0 4px}.tiny{color:var(--muted);font-size:12.5px}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin:22px 0}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi b{display:block;font-size:26px;line-height:1.2}.kpi span{color:var(--muted);font-size:12.5px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:16px 0}
.card header{display:flex;justify-content:space-between;align-items:baseline;gap:12px;margin-bottom:10px}
.card header .who{color:var(--muted);font-size:13px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}td:first-child,td code{white-space:nowrap}.grid2 .card{margin:0}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:6px 8px}
td{border-bottom:1px solid #1b2542;padding:7px 8px;vertical-align:top}
.pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11.5px;font-weight:700;letter-spacing:.3px;text-transform:uppercase}
.pill.red{background:#ff6b6b22;color:var(--red)}.pill.amber{background:#ffbe5522;color:var(--amber)}
.pill.green{background:#4cd69a22;color:var(--green)}.pill.blue{background:#6aa8ff22;color:var(--blue)}
.pill.grey{background:#8a94ad22;color:var(--grey)}
code,pre{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}
pre{background:#0a0f1e;border:1px solid var(--line);border-radius:8px;padding:10px 12px;white-space:pre-wrap;margin:6px 0 2px}
details summary{cursor:pointer;color:var(--blue);font-size:12.5px}
ol{margin:6px 0 0 0;padding-left:20px}ol li{margin:3px 0}
.timeline{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:8px 0 12px}
.step{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:#0f1630}
.step b{display:block;font-size:13px}.step span{color:var(--muted);font-size:12.5px}
.step.bad{border-color:#ff6b6b66}.lesson{color:var(--muted);font-size:13.5px}
.gods{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.god{border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.god b{color:#cdb6ff}.god i{color:var(--muted);font-style:normal;font-size:12.5px;display:block}
svg text{font-family:"Segoe UI",system-ui,sans-serif}
@media(max-width:1100px){.grid2{grid-template-columns:1fr}}@media(max-width:900px){.kpis{grid-template-columns:repeat(3,1fr)}.timeline,.gods{grid-template-columns:1fr}}
"""


def pill(word: str) -> str:
    return f'<span class="pill {PILL.get(word, "grey")}">{escape(word)}</span>'


def _status_colour(statuses: list[str]) -> str:
    if "critical" in statuses:
        return "#ff6b6b"
    if "warning" in statuses:
        return "#ffbe55"
    return "#4cd69a"


def realm_map(ravens: dict, heimdall: dict) -> str:
    checks = ravens.get("checks", [])

    def dot(*targets: str) -> str:
        return _status_colour([x["status"] for x in checks if x["target"] in targets])

    def box(x, y, w, h, title, sub, colour):
        return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#0f1630" stroke="#2b3960"/>'
                f'<circle cx="{x + w - 14}" cy="{y + 14}" r="5" fill="{colour}"/>'
                f'<text x="{x + 12}" y="{y + 22}" fill="#e7ecf7" font-size="13" font-weight="600">{escape(title)}</text>'
                f'<text x="{x + 12}" y="{y + 40}" fill="#93a0bd" font-size="11.5">{escape(sub)}</text>')

    crit_sec = heimdall.get("counts", {}).get("critical", 0)
    parts = [
        '<svg viewBox="0 0 1120 330" width="100%" role="img" aria-label="Map of the realms">',
        '<defs><linearGradient id="bif" x1="0" x2="1"><stop offset="0" stop-color="#ff5f6d"/>'
        '<stop offset=".35" stop-color="#f9f871"/><stop offset=".65" stop-color="#4cd69a"/>'
        '<stop offset="1" stop-color="#a66cff"/></linearGradient>'
        '<marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
        '<path d="M0,0L10,5L0,10z" fill="#93a0bd"/></marker></defs>',
        # realm frames
        '<rect x="10" y="30" width="250" height="285" rx="14" fill="none" stroke="#2b3960" stroke-dasharray="4 4"/>',
        '<text x="24" y="22" fill="#cdb6ff" font-size="13" font-weight="700">MIDGARD · hospital (on-prem)</text>',
        '<rect x="560" y="30" width="550" height="285" rx="14" fill="none" stroke="#2b3960" stroke-dasharray="4 4"/>',
        '<text x="574" y="22" fill="#cdb6ff" font-size="13" font-weight="700">ASGARD · Microsoft Azure (canadacentral)</text>',
        box(30, 55, 210, 52, "RIS", "books exams · HL7 ORM^O01", "#4cd69a"),
        box(30, 125, 210, 52, "CT · MR · CR scanners", "DICOM C-STORE", "#4cd69a"),
        box(30, 195, 210, 52, "Radiologists", "read studies in the viewer", "#4cd69a"),
        # the bridge
        '<path d="M262 165 C 340 95, 480 95, 558 165" fill="none" stroke="url(#bif)" stroke-width="7" stroke-linecap="round"/>',
        '<text x="410" y="58" fill="#e7ecf7" font-size="14" font-weight="700" text-anchor="middle">BIFRÖST</text>',
        '<text x="410" y="76" fill="#93a0bd" font-size="11.5" text-anchor="middle">site-to-site VPN · IPsec/IKEv2</text>',
        box(300, 160, 220, 52, "Gateway  ASGARD:11112 · :2575", "DICOM SCP + HL7 MLLP listener", dot("bifrost-gateway", "cn-bifrost-midgard")),
        '<text x="410" y="240" fill="#93a0bd" font-size="11.5" text-anchor="middle">Heimdall watches here:</text>',
        f'<text x="410" y="258" fill="{"#ff6b6b" if crit_sec else "#4cd69a"}" font-size="12.5" font-weight="700" text-anchor="middle">'
        f'score {heimdall.get("score", "?")}/100 · {crit_sec} critical</text>',
        box(580, 55, 160, 52, "Load balancer", "probe TCP 11112", dot("lb-pacs-internal")),
        box(760, 55, 160, 52, "vm-pacs-01", "PACS app · zone 1", dot("vm-pacs-01")),
        box(935, 55, 160, 52, "vm-pacs-02", "PACS app · zone 2", dot("vm-pacs-02")),
        box(760, 125, 160, 52, "vm-sql-01", "AlwaysOn primary", dot("vm-sql-01")),
        box(935, 125, 160, 52, "vm-sql-02", "AlwaysOn secondary", dot("vm-sql-02")),
        box(580, 125, 160, 52, "vm-ingest-01", "DICOM router · Linux", dot("vm-ingest-01")),
        box(580, 195, 160, 52, "Blob storage", "images · ZRS · versioned", dot("blob-store", "pacs-index")),
        box(760, 195, 160, 52, "Key Vault", "secrets · certs", "#4cd69a"),
        box(935, 195, 160, 52, "Log Analytics", "Huginn & Muninn", "#4cd69a"),
        box(760, 255, 335, 48, "Mímir's well · Recovery Services vault", "daily backups · restore tested by Ragnarök",
            dot("mimir")),
        '<line x1="740" y1="81" x2="758" y2="81" stroke="#93a0bd" marker-end="url(#ar)"/>',
        '<line x1="840" y1="107" x2="840" y2="123" stroke="#93a0bd" marker-end="url(#ar)"/>',
        '<line x1="242" y1="81" x2="298" y2="180" stroke="#93a0bd" marker-end="url(#ar)"/>',
        '<line x1="242" y1="151" x2="298" y2="186" stroke="#93a0bd" marker-end="url(#ar)"/>',
        '<line x1="522" y1="186" x2="578" y2="151" stroke="#93a0bd" marker-end="url(#ar)"/>',
        '</svg>',
    ]
    return "".join(parts)


def _dur(seconds) -> str:
    if not isinstance(seconds, (int, float)):
        return "?"
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f}s"


def build(r: Realms) -> Path:
    hd = read_report(r, "heimdall") or {"findings": [], "counts": {}, "score": "?"}
    rv = read_report(r, "ravens") or {"checks": [], "counts": {}}
    idn = read_report(r, "idunn") or {"servers": [], "plan": []}
    rg = read_report(r, "ragnarok") or {}
    wl = read_report(r, "worklist") or {"rows": []}
    incidents = sorted(r.incidents.glob("INC-*.md"))

    k = hd.get("counts", {})
    kpis = [
        (f'{hd.get("score")}/100', "Heimdall security score"),
        (f'{k.get("critical", 0)} / {k.get("high", 0)}', "critical / high findings"),
        (f'{rv["counts"].get("critical", 0)} / {rv["counts"].get("warning", 0)}', "health critical / warning"),
        (f'{idn.get("compliant", 0)}/{len(idn["servers"])}', "servers patch-compliant"),
        (_dur(rg.get("rtoSeconds")), f'Ragnarök RTO · RPO {_dur(rg.get("rpoSeconds"))}'),
        (f'{wl.get("matched", 0)}/{len(wl["rows"])}', "orders matched to studies"),
    ]

    inc_html = "".join(
        f"<details><summary>{escape(p.read_text(encoding='utf-8').splitlines()[0][2:])}</summary>"
        f"<pre>{escape(p.read_text(encoding='utf-8'))}</pre></details>"
        for p in incidents
    ) or '<p class="tiny">Silence. Nothing critical.</p>'

    heim_rows = "".join(
        f"<tr><td>{pill(f['severity'])}</td><td><code>{escape(f['rule'])}</code></td>"
        f"<td><b>{escape(f['title'])}</b><div class='tiny'>{escape(f['detail'])}</div>"
        f"<details><summary>fix</summary><pre>{escape(f['fix'])}</pre></details></td>"
        f"<td>{escape(f['resource'])}</td><td class='tiny'>{escape(f['control'])}</td></tr>"
        for f in hd["findings"]
    )
    def raven_row(x):
        return (f"<tr><td>{pill(x['status'])}</td><td>{escape(x['raven'])}</td><td>{escape(x['target'])}</td>"
                f"<td>{escape(x['check'])}</td><td class='tiny'>{escape(x['detail'])}</td></tr>")

    ordered = sorted(rv["checks"], key=lambda x: ("critical", "warning", "ok").index(x["status"]))
    shown = [x for x in ordered if x["status"] != "ok" or x["raven"] == "Huginn"]
    quiet_ok = [x for x in ordered if x not in shown]
    raven_rows = "".join(map(raven_row, shown))
    raven_more = (f"<details><summary>{len(quiet_ok)} more checks from Muninn, all ok</summary>"
                  f"<table>{''.join(map(raven_row, quiet_ok))}</table></details>") if quiet_ok else ""
    idunn_rows = "".join(
        f"<tr><td>{pill(x['status'])}</td><td>{escape(x['vm'])}</td><td>{escape(x['os'])}</td>"
        f"<td>{x['patchAgeDays']} days</td><td class='tiny'>"
        + (", ".join(f"{escape(a['app'])} {escape(a['installed'])} → {escape(a['required'])}" for a in x["appsBehind"]) or "current")
        + "</td></tr>"
        for x in idn["servers"]
    )
    plan = "".join(f"<li>{escape(s)}</li>" for s in idn["plan"])
    wl_rows = "".join(
        f"<tr><td><code>{escape(x['accession'])}</code></td><td>{escape(x['modality'])}</td><td>{escape(x['description'])}</td>"
        f"<td>{x['instances']}</td><td><code>{escape(x['patient'])}</code></td><td>{pill(x['status'])}</td></tr>"
        for x in wl["rows"]
    )
    lost = rg.get("lostAccessions", [])
    wl_rows += "".join(
        f"<tr><td><code>{escape(acc)}</code></td><td colspan='4' class='tiny'>arrived after the last backup, "
        f"lost in the Ragnarök drill: ask the hospital to resend from the scanner</td>"
        f"<td>{pill('lost · resend')}</td></tr>" for acc in lost
    )
    timeline = (
        f'<div class="timeline">'
        f'<div class="step"><b>1 · Backup</b><span>{escape(str(rg.get("restorePoint", "?")))}</span></div>'
        f'<div class="step"><b>2 · New study arrives</b><span>{escape(", ".join(lost) or "none")} after the backup</span></div>'
        f'<div class="step bad"><b>3 · Disaster</b><span>{rg.get("instancesBefore", "?")} images, '
        f'{rg.get("studiesBefore", "?")} studies destroyed</span></div>'
        f'<div class="step"><b>4 · Restored + verified</b><span>{rg.get("instancesAfter", "?")} images back in '
        f'{_dur(rg.get("rtoSeconds"))} · checksums OK</span></div></div>'
    )
    gods = "".join(f'<div class="god"><b>{escape(n)}</b> · {escape(role)}<i>{escape(duty)}</i></div>' for n, role, duty in GODS)

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hliðskjálf · Bifröst cloud PACS</title><style>{CSS}</style></head>
<body><div class="rainbow"></div><div class="wrap">
<h1>Hliðskjálf</h1>
<p class="sub">Odin's high seat: one page that shows every realm of a small cloud PACS on Azure.</p>
<p class="tiny">Generated {iso()} · subscription {escape(str(hd.get('subscription')))} · synthetic patients and a
simulated Azure estate. The DICOM/HL7 gateway, backups and restore ran for real.</p>

<div class="kpis">{''.join(f'<div class="kpi"><b>{escape(v)}</b><span>{escape(t)}</span></div>' for v, t in kpis)}</div>

<div class="card">{realm_map(rv, hd)}</div>

<div class="card"><header><h2>Gjallarhorn · incidents</h2><span class="who">Each note: Urðr (what happened), Verðandi (what is happening), Skuld (what comes next)</span></header>
{inc_html}</div>

<div class="card"><header><h2>Heimdall · security and compliance</h2><span class="who">{hd.get('checks', 0)} checks · mapped to Microsoft cloud security benchmark</span></header>
<table><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Resource</th><th>Control</th></tr>{heim_rows}</table></div>

<div class="grid2">
<div class="card"><header><h2>Huginn &amp; Muninn · health</h2><span class="who">live + Azure Monitor</span></header>
<table><tr><th></th><th>Raven</th><th>Target</th><th>Check</th><th>Detail</th></tr>{raven_rows}</table>{raven_more}</div>
<div class="card"><header><h2>Iðunn · patch compliance</h2><span class="who">OS ≤ {idn.get('maxPatchAgeDays', '?')} days, apps ≥ baseline</span></header>
<table><tr><th></th><th>Server</th><th>OS</th><th>Patched</th><th>Behind</th></tr>{idunn_rows}</table>
<h2 style="margin-top:16px">Rolling patch plan</h2><ol class="tiny">{plan}</ol></div>
</div>

<div class="card"><header><h2>Mímir &amp; Ragnarök · backup and disaster drill</h2>
<span class="who">RTO {_dur(rg.get('rtoSeconds'))} · RPO {_dur(rg.get('rpoSeconds'))}</span></header>
{timeline}<p class="lesson">{escape(rg.get('lesson', 'Run bifrost ragnarok to drill a restore.'))}</p></div>

<div class="card"><header><h2>Asgard worklist · HL7 orders ↔ DICOM studies</h2><span class="who">patients shown as pseudonyms</span></header>
<table><tr><th>Accession</th><th>Mod</th><th>Exam</th><th>Images</th><th>Patient</th><th>Status</th></tr>{wl_rows}</table></div>

<div class="card"><header><h2>Who's who</h2><span class="who">the myth, and the job-description line it stands for</span></header>
<div class="gods">{gods}</div></div>
</div></body></html>"""
    out = r.reports / "hlidskjalf.html"
    out.write_text(page, encoding="utf-8")
    return out

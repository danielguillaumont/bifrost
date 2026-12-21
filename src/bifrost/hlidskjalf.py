"""Hliðskjálf: Odin's high seat, from which he can see all nine realms.

Writes two things at the end of the saga, from the JSON reports of the run:
  - postmortem.md   a blameless post-incident review, told by the three Norns:
                    Urðr (what happened), Verðandi (what we did), Skuld (what we will change)
  - dashboard.html  a single-file dashboard of the whole run (also written as index.html)

and, for `bifrost ragnarok`, the control-validation scorecard. All of them use the Aurora design
system in brand.py, the same one as the website.
"""

from __future__ import annotations

from html import escape

from . import brand, muninn

SEV_CLASS = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info", "exception": "info"}

ACTS = [
    ("1", "Heimdall", "Protect", "Terraform plan: laws, attack paths, secrets"),
    ("2", "Bifröst", "Protect", "terraform apply builds Asgard"),
    ("3", "Freyr", "Identify", "the app writes customer data"),
    ("4", "Huginn · Frigg", "Identify", "posture, drift, predicted attack paths"),
    ("5", "Loki", "Red team", "a leaked key becomes an account takeover"),
    ("6", "Muninn", "Detect", "CloudTrail detections → one incident"),
    ("7", "Thor", "Respond", "contain, repair, verify, eradicate"),
    ("8", "Mimir", "Recover", "restore from S3 versions, verify hashes"),
    ("9", "Gleipnir", "Protect", "guardrails proven on the real trail"),
    ("10", "Huginn", "Detect", "console change auto-fixed; no drift"),
    ("11", "Norns", "Govern", "postmortem, compliance, evidence"),
]
UNSEEN = {"T1552.001": "outside our walls (public GitHub): what push protection is for"}


def _t(iso: str) -> str:
    return iso[11:23] if iso and len(iso) > 19 else iso


def _dur(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.2f} s"


def _incident(r: dict) -> dict:
    return next(i for i in r["muninn"]["incidents"] if i["id"] == r["thor"]["incident"])


# --------------------------------------------------------------------------
# Postmortem
# --------------------------------------------------------------------------

def postmortem(r: dict) -> str:
    s, attack, response, rec = r["summary"], r["loki"], r["thor"], r["mimir"]
    before, after, inc, g = r["huginn-before"], r["huginn-after"], _incident(r), r["gleipnir"]
    d = s["detect"]
    by_tech = {a["technique"]: a for a in inc["alerts"]}
    predicted = r["frigg-before"]["findings"][0] if r["frigg-before"]["findings"] else None
    lines = [
        f"# Post-incident review · {inc['id']} · {inc['title']}",
        "",
        "_Blameless format: we look at how the system allowed this, not who to blame._",
        "",
        "## Summary",
        "",
        f"An access key belonging to **hodr** (an engineer's IAM user created by hand, outside Terraform) was pushed to a "
        f"public dotfiles repository. A scraper found it, and the attacker used it from `{attack['attacker_ip']}` to escalate "
        f"to admin through an over-broad `iam:PutUserPolicy` permission, stop CloudTrail, create a backdoor user, download "
        f"{len(attack['objects_touched'])} customer records, overwrite them with ciphertext, and schedule the KMS key for deletion.",
        "",
        (f"**The path was predicted.** Frigg's attack-path analysis flagged `{predicted['summary']}` "
         f"({predicted['hops'][0]['via']}) the day before, and named the statement to remove "
         f"(`{predicted['hops'][0]['grant']}`). The attacker walked exactly that path." if predicted else ""),
        "",
        f"Muninn raised **{d['alerts']} alerts** across **{len(d['techniques'])} ATT&CK techniques** and correlated them into "
        f"**one incident**. Thor contained it automatically and proved containment by replaying the attacker's keys "
        f"(all denied). Mimir restored all {rec['objects']} objects from S3 versions; every SHA-256 matched.",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Time to detect (first malicious call → incident) | {_dur(d['mttd_seconds'])} |",
        f"| Time to contain (incident → containment verified) | {_dur(response['time_to_contain_seconds'])} |",
        f"| Data stolen | {len(attack['objects_touched'])} synthetic customer records (confidentiality impact: yes) |",
        f"| Data lost (RPO) | {rec['rpo_objects_lost']} objects |",
        f"| Recovery time (RTO) | {rec['rto_ms']} ms |",
        f"| Posture score before → after | {before['score']} → {after['score']} |",
        f"| With the Gleipnir guardrails in place | {g['attack_blocked']}/{g['attack_calls']} attack calls blocked, "
        f"{g['legit_broken']}/{g['legit_calls']} legitimate calls broken |",
        "",
        "_The emulator runs at machine speed; in a real account the same pipeline works in seconds to minutes, "
        "bounded by CloudTrail delivery (~5 min) or EventBridge (near real time)._",
        "",
        "## Urðr · what happened (timeline, UTC)",
        "",
        "| Time | ATT&CK | Tactic | Attacker action | Detected by | Guardrail that would have stopped it |",
        "|---|---|---|---|---|---|",
    ]
    stops = {t["technique"]: t for t in g["techniques"]}
    for st in attack["steps"]:
        a = by_tech.get(st["technique"])
        det = f"{a['detection']} {a['title']}" if a else UNSEEN.get(st["technique"], "—")
        stop = stops.get(st["technique"])
        guard = ", ".join(stop["blocked_by"]) if stop and stop["blocked"] else ("not deniable (GetCallerIdentity)"
                                                                                if st["technique"] == "T1078.004" else "—")
        lines.append(f"| {_t(st['at'])} | {st['technique']} | {st['tactic']} | {st['what']} | {det} | {guard} |")
    lines += ["", "## Verðandi · what we did (response)", "", "| Phase | Action | Target | Result |", "|---|---|---|---|"]
    for a in response["actions"]:
        lines.append(f"| {a['phase']} | {a['action']} | `{a['target']}` | {a['result']} |")
    lines += [
        "",
        f"Evidence: `{response['evidence']['records']}` CloudTrail records, SHA-256 `{response['evidence']['sha256']}`, "
        "and every report of this run is hashed in `manifest.json` (the evidence pack).",
        "",
        "## Root cause (five whys)",
        "",
        "1. **Why could the attacker get admin?** hodr's user had `iam:PutUserPolicy` on `*`, so it could write itself any policy.",
        "2. **Why did it have that?** It was added by hand two years ago to avoid waiting on permission tickets.",
        "3. **Why wasn't it fixed?** It was never in Terraform, so Heimdall never saw it. Huginn flagged it "
        "(TYR-IAM-02, unmanaged drift) and Frigg showed the full path to admin, but the finding sat in a backlog.",
        "4. **Why did a leaked key work from the internet?** Static IAM user keys work from anywhere; nothing tied them "
        "to the corporate network. (The app had no such key: it runs on an EC2 role.)",
        "5. **Why did the data survive?** Versioning on the vault (a Tyr law), and Thor cancelled the KMS key deletion "
        "inside the waiting period.",
        "",
        "## Skuld · what we will change (action items)",
        "",
        "| # | Action | Type | Status |",
        "|---|---|---|---|",
        "| 1 | Roll out the Gleipnir SCPs (`terraform/gleipnir`): network perimeter for user keys, audit-trail and KMS "
        "protection, IAM changes only through the pipeline, Canadian regions only | Prevent | ready: replay shows "
        f"{g['attack_blocked']}/{g['attack_calls']} attack calls blocked, {g['legit_broken']} legitimate calls broken |",
        "| 2 | Move humans to IAM Identity Center (SSO, MFA, short-lived credentials); no IAM users for people | Prevent | planned |",
        "| 3 | Frigg critical paths and Huginn drift findings get a 7-day SLA and page the owning team | Govern | planned |",
        "| 4 | Secret scanning with push protection on every repo, personal forks included; auto-quarantine "
        "keys AWS reports as exposed | Detect | repo scan in CI ✔ |",
        "| 5 | S3 Object Lock (governance mode) on the vault so versions can't be deleted either | Recover | planned |",
        "",
    ]
    return "\n".join(x for x in lines if x is not None)


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------

SITE = "https://danielguillaumont.github.io/bifrost/"

CSS = """
.topbar{position:sticky;top:0;z-index:10;background:rgb(11 15 18/82%);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom:1px solid var(--line-1)}
.topbar .in{max-width:1200px;margin:0 auto;padding:12px 24px;display:flex;align-items:center;gap:14px}
.brandlink{display:flex;align-items:center;gap:10px;color:var(--text-1);text-decoration:none;font-weight:750;letter-spacing:-.02em;font-size:16px}
.topbar .crumb{color:var(--text-3);font-weight:400}.topbar .crumb b{color:var(--text-1);font-weight:600}
.topbar nav{margin-left:auto;display:flex;gap:20px;font-size:14px}.topbar nav a{color:var(--text-2);text-decoration:none}.topbar nav a:hover{color:var(--text-1)}
main{max-width:1200px;margin:0 auto;padding:44px 24px 96px}
.hero h1{font-size:clamp(32px,4.4vw,48px);letter-spacing:-.035em;display:flex;align-items:center;gap:14px}
.hero h1 .rune{font-size:.8em}
.sub{color:var(--text-2);max-width:860px;margin:14px 0 18px;font-size:16.5px}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 28px}
.meta span{font:500 11.5px/1 var(--font-mono);font-stretch:100%;color:var(--text-2);background:var(--surface-1);border:1px solid var(--line-1);border-radius:999px;padding:7px 11px}
.meta span b{color:var(--text-1);font-weight:600}
.sec{margin-top:72px}
h2{font-size:clamp(22px,2.6vw,28px);letter-spacing:-.03em;margin:14px 0 18px;line-height:1.15}
h2 small{display:block;margin-top:8px;font:400 14.5px/1.5 var(--font-sans);letter-spacing:0;color:var(--text-2)}
h3{font-size:18px;letter-spacing:-.02em;margin:28px 0 8px}h3 small{font-weight:400;letter-spacing:0;font-size:13.5px}
main p{margin:12px 0}
main table{background:var(--surface-1);border:1px solid var(--line-1);border-radius:var(--r-card);border-collapse:separate;border-spacing:0;overflow:hidden;font-size:13.5px}
main th{background:var(--surface-2)}
main td code{background:none;border:0;padding:0;font-size:.84em;color:var(--text-1)}main td:first-child code,td:nth-child(2) code{white-space:nowrap}
.acts{display:grid;grid-template-columns:repeat(11,minmax(0,1fr));gap:6px;margin-top:14px}
.act{position:relative;background:var(--surface-1);border:1px solid var(--line-1);border-radius:10px;padding:10px 9px 11px;font-size:11.5px;line-height:1.4;color:var(--text-2);min-height:128px}
.act .rune{display:block;font-size:20px;line-height:1;margin-bottom:8px}
.act i{position:absolute;top:10px;right:9px;font:600 10px/1 var(--font-mono);font-style:normal;color:var(--text-3)}
.act b{display:block;color:var(--text-1);font-size:13px;letter-spacing:-.01em}
.act em{display:inline-block;font:500 9.5px/1 var(--font-mono);font-style:normal;letter-spacing:.04em;text-transform:uppercase;color:var(--accent);margin:5px 0 6px}
.act.loki{border-color:rgb(255 90 106/35%);background:linear-gradient(180deg,rgb(255 90 106/9%),var(--surface-1))}.act.loki .rune,.act.loki em{color:var(--crit)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}.two>div{min-width:0}
.matrix{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.tac{background:var(--surface-1);border:1px solid var(--line-1);border-radius:var(--r-card);padding:12px}
.tac h4{margin:0 0 10px;font:500 10.5px/1.3 var(--font-mono);font-stretch:112.5%;letter-spacing:.06em;text-transform:uppercase;color:var(--text-3)}
.tech{background:var(--crit-soft);border:1px solid rgb(255 90 106/25%);border-radius:8px;padding:8px 10px;font-size:12.5px;margin-bottom:6px}
.tech b{font:600 11px/1.2 var(--font-mono);color:var(--crit)}.tech span{display:block;color:var(--text-1);margin-top:3px}
.path{display:flex;flex-wrap:wrap;align-items:center;gap:8px;background:var(--surface-1);border:1px solid rgb(255 90 106/30%);border-radius:var(--r-card);padding:14px 16px;margin:12px 0}
.path > code{background:none;border:0;color:var(--text-3)}
.node{font:600 12px/1 var(--font-mono);font-stretch:100%;background:var(--surface-2);border:1px solid var(--line-2);border-radius:6px;padding:8px 10px;color:var(--text-1)}
.node.entry{border-color:rgb(255 180 84/55%);color:var(--watch);background:var(--watch-soft)}.node.sink{border-color:rgb(255 90 106/55%);color:var(--crit);background:var(--crit-soft)}
.hop{color:var(--text-3);font-size:11.5px;text-align:center;line-height:1.3}.hop code{display:block;background:none;border:0;padding:0;color:var(--text-2)}
.hop::after{content:"⟶";display:block;color:var(--text-3);font-size:14px;line-height:1}
footer{margin-top:72px;padding-top:24px;border-top:1px solid var(--line-1);color:var(--text-3);font-size:13px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
@media(max-width:1000px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.acts{grid-template-columns:repeat(4,minmax(0,1fr))}.two{grid-template-columns:1fr}.matrix{grid-template-columns:repeat(2,minmax(0,1fr))}
main table{display:block;overflow-x:auto}.topbar nav{display:none}}
"""


def _top(crumb: str, links: list[tuple[str, str]]) -> str:
    """The sticky top bar: the mark, where you are, and where you can go."""
    nav = "".join(f'<a href="{h}">{escape(t)}</a>' for t, h in links)
    return (f'<header class="topbar"><div class="in"><a class="brandlink" href="{SITE}">{brand.mark(26, "top")}Bifröst</a>'
            f'<span class="crumb">/ <b>{crumb}</b></span><nav>{nav}</nav></div></header>')


def _h2(god: str, eyebrow: str, title: str, small: str = "") -> str:
    """A section heading: a rune-led mono eyebrow, the title, and a one-line context."""
    rune = brand.RUNES.get(god, "")
    return (f'<div class="eyebrow sec"><span class="rune">{rune}</span>{eyebrow}</div>'
            f'<h2>{title}{f"<small>{small}</small>" if small else ""}</h2>')



def _sev(s: str) -> str:
    return f'<span class="sev {SEV_CLASS.get(s, "low")}">{escape(s)}</span>'


def _findings_table(findings: list[dict], with_where: bool = True) -> str:
    if not findings:
        return '<p class="okc">No findings.</p>'
    head = "<tr><th>Severity</th><th>Rule</th><th>Resource</th><th>Finding</th>" + ("<th>Where</th>" if with_where else "") + "</tr>"
    rows = []
    for f in findings:
        where = f"<td><code>{escape(f['file'])}:{f['line']}</code></td>" if with_where and f.get("file") else ("<td></td>" if with_where else "")
        rows.append(f"<tr><td>{_sev(f['severity'])}</td><td><code>{escape(f['law'])}</code><br><span class='dim'>{escape(f['control'])}</span></td>"
                    f"<td><code>{escape(f['resource'])}</code></td><td>{escape(f['message'])}</td>{where}</tr>")
    return f"<table>{head}{''.join(rows)}</table>"


def _path_html(p: dict) -> str:
    parts = [f'<span class="node entry">{escape(p["entry"])}</span>', '<span class="hop"></span>',
             f'<span class="node">{escape(p["start"])}</span>']
    for h in p["hops"]:
        parts.append(f'<span class="hop">{escape(h["via"])}<code>{escape(h["technique"])}</code></span>')
        parts.append(f'<span class="node{" sink" if h["to"] == "ADMIN" else ""}">{escape(h["to"])}</span>')
    if p["sink"] != "admin":
        parts += ['<span class="hop"></span>', f'<span class="node sink">{escape(p["sink_title"])}</span>']
    elif not p["hops"] or p["hops"][-1]["to"] != "ADMIN":
        parts += ['<span class="hop">already has<code>Action * on *</code></span>', '<span class="node sink">ADMIN</span>']
    grants = "; ".join(h["grant"] for h in p["hops"] if h["grant"])
    return (f'<div class="path">{_sev(p["severity"])} <code>{p["id"]}</code> {"".join(parts)}</div>'
            + (f'<p class="dim" style="margin:-4px 0 10px 4px">opened by <code>{escape(grants)}</code></p>' if grants else ""))


def _paths_table(report: dict) -> str:
    rows = "".join(
        f"<tr><td>{_sev(p['severity'])}</td><td>{escape(p['entry'])}</td><td>{escape(p['summary'])}</td></tr>"
        for p in report["paths"])
    return f"<table><tr><th>Severity</th><th>Who could start</th><th>Path</th></tr>{rows}</table>"


def render(r: dict) -> str:
    s, gate, pr_gate = r["summary"], r["heimdall-asgard"], r["heimdall-loki-pr"]
    before, after, attack, inc = r["huginn-before"], r["huginn-after"], r["loki"], _incident(r)
    response, rec, g, comp, ops = r["thor"], r["mimir"], r["gleipnir"], r["compliance"], r["clickops"]
    fb, fa = r["frigg-before"], r["frigg-after"]
    d = s["detect"]
    by_tech = {a["technique"]: a for a in inc["alerts"]}
    cis, nist = comp["after"]["summary"].values()
    kpis = [
        ("bad", "Gate", "BLOCKED", f"Loki's PR · {s['gate']['loki_pr']['blocking']} blocking · {s['gate']['loki_pr']['new_attack_paths']} new attack path"),
        ("gold", "Predict", f"{len(d['predicted_paths_walked'])}/{len(fb['findings'])}", "predicted attack paths walked by Loki"),
        ("bad", "Detect", f"{d['alerts']} alerts", f"→ 1 incident · {len(d['techniques'])} ATT&CK techniques"),
        ("good", "Contain", _dur(response["time_to_contain_seconds"]), "to contain · attacker keys denied"),
        ("good", "Recover", f"{rec['verified']}/{rec['objects']}", f"restored &amp; SHA-256 verified · RPO {rec['rpo_objects_lost']}"),
        ("good", "Prevent", f"{g['attack_blocked']}/{g['attack_calls']}", f"attack calls the guardrails stop · {g['legit_broken']} legit broken"),
        ("good", "Posture", f"{s['posture_before']['score']} → {s['posture_after']['score']}", "live posture · 0 drift · 0 attack paths"),
        ("good", "Comply", f"{cis['passed']}/{cis['automated']} · {nist['passed']}/{nist['automated']}", "CIS v3.0.0 · NIST 800-53 automated controls"),
    ]
    kpi_html = "".join(f'<div class="kpi {c}"><span class="label">{lbl}</span><b>{v}</b><span>{t}</span></div>' for c, lbl, v, t in kpis)
    acts_html = "".join(
        f'<div class="act{" loki" if god == "Loki" else ""}"><span class="rune">{brand.RUNES.get(god.split(" ")[0], "")}</span>'
        f'<i>{int(n):02d}</i><b>{god}</b><em>{csf}</em><br>{escape(what)}</div>'
        for n, god, csf, what in ACTS)

    stops = {t["technique"]: t for t in g["techniques"]}
    timeline = []
    for st in attack["steps"]:
        a = by_tech.get(st["technique"])
        det = (f"{_sev(a['severity'])} <code>{a['detection']}</code> {escape(a['title'])}" if a
               else f'<span class="dim">{escape(UNSEEN.get(st["technique"], "—"))}</span>')
        stop = stops.get(st["technique"])
        guard = (f"<span class='okc'>stopped</span> <span class='dim'>{escape(', '.join(stop['blocked_by']))}</span>"
                 if stop and stop["blocked"] else "<span class='dim'>—</span>")
        timeline.append(f"<tr><td><code>{_t(st['at'])}</code></td><td><code>{st['technique']}</code><br><span class='dim'>{st['tactic']}</span></td>"
                        f"<td>{escape(st['what'])}</td><td>{det}</td><td>{guard}</td></tr>")

    tactics: dict[str, list] = {}
    for a in inc["alerts"]:
        tactics.setdefault(a["tactic"], [])
        if a["technique"] not in [x["technique"] for x in tactics[a["tactic"]]]:
            tactics[a["tactic"]].append(a)
    order = [t for t in muninn.TACTIC_ORDER if t in tactics]
    matrix = "".join(
        f'<div class="tac"><h4>{t}</h4>' + "".join(
            f'<div class="tech"><b>{a["technique"]}</b><span>{escape(a["title"])}</span></div>' for a in tactics[t]) + "</div>"
        for t in order)

    thor_rows = "".join(
        f"<tr><td><b>{a['phase']}</b></td><td>{escape(a['action'])}</td><td><code>{escape(a['target'])}</code></td>"
        f"<td class='dim'>{escape(a['result'])}</td><td><code>{a['elapsed_ms']} ms</code></td></tr>" for a in response["actions"])
    replay_rows = "".join(
        f"<tr><td><code>{r_['user']}</code></td><td><code>{r_['access_key']}</code></td><td>{r_['call']}</td>"
        f"<td class='{'okc' if r_['result'] != 'ok' else 'badc'}'>{r_['result']}</td></tr>" for r_ in response["replay"])
    drift_rows = "".join(f"<tr><td>{_sev(x['severity'])}</td><td><code>{escape(x['resource'])}</code></td><td>{escape(x['change'])}</td></tr>"
                         for x in before["drift"]) or "<tr><td colspan=3 class='okc'>No drift.</td></tr>"
    guard_rows = "".join(
        f"<tr><td><code>{escape(x['name'])}</code></td><td>{x['statements']} · {x['size']} chars</td>"
        f"<td>{x['attack_calls_blocked']}</td><td class='{'okc' if x['legit_calls_broken'] == 0 else 'badc'}'>{x['legit_calls_broken']}</td>"
        f"<td class='dim'>{escape(x['first_stop']['action'] + ' by ' + x['first_stop']['who']) if x['first_stop'] else '—'}</td></tr>"
        for x in g["guardrails"])
    comp_rows = []
    prev = {(c["framework"], c["id"]): c["status"] for c in comp["before"]["controls"]}
    for c in comp["after"]["controls"]:
        cls = {"pass": "okc", "fail": "badc"}.get(c["status"], "dim")
        b = prev[(c["framework"], c["id"])]
        comp_rows.append(f"<tr><td class='dim'>{escape(c['framework'].split(' ')[0])}</td><td><code>{escape(c['id'])}</code></td>"
                         f"<td>{escape(c['title'])}</td><td class='{ {'pass': 'okc', 'fail': 'badc'}.get(b, 'dim') }'>{b}</td>"
                         f"<td class='{cls}'>{c['status']}</td><td class='dim'>{escape(', '.join(e['ref'] for e in c['evidence']) or 'manual')}</td></tr>")
    comp_bars = "".join(
        f'<div class="kpi"><b>{v["passed"]}/{v["automated"]}</b><span>{escape(k)} · {v["manual"]} manual</span>'
        f'<div class="bar"><i style="width:{v["percent"]}%"></i></div></div>' for k, v in comp["after"]["summary"].items())
    opened = pr_gate.get("new_attack_paths", [])
    leak = r["leaks-dotfiles"]["leaks"]
    ops_rows = "".join(f"<tr><td>{_sev(a['severity'])} <code>{a['detection']}</code></td><td>{escape(a['summary'])}</td></tr>"
                       for a in ops["alerts"]) + "".join(
        f"<tr><td><b>Remediate</b></td><td>{escape(f['action'])} <code>{escape(f['target'])}</code></td></tr>" for f in ops["remediations"])

    return f"""<!DOCTYPE html>
<html lang="en"><head>{brand.head("Hliðskjálf · the Bifröst saga", "One run of bifrost saga: gate, predict, attack, detect, respond, recover, prevent, prove.", CSS)}</head><body>
{_top("Hliðskjálf", [("Postmortem", "postmortem.md"), ("Evidence", "manifest.json"), ("Source", "https://github.com/danielguillaumont/bifrost")])}
<main><div class="hero">
<div class="eyebrow bare"><span class="rune">ᛟ</span>Odin's high seat · incident dashboard</div>
<h1 style="margin-top:14px">The saga, as it happened</h1>
<p class="sub">One run of <code>bifrost saga</code>: gate → deploy → predict → attack → detect → respond → recover → prevent → verify → prove,
against a local AWS emulator with IAM enforced and every API call audited.</p>
<div class="meta"><span>run <b>{escape(s['started'][:19].replace('T', ' '))} UTC</b></span><span><b>{s['duration_seconds']} s</b> end to end</span>
<span><b>{s['trail_events']}</b> audited API calls</span><span>incident <b>{escape(inc['id'])}</b></span></div></div>
<div class="kpis">{kpi_html}</div>
<div class="acts">{acts_html}</div>

{_h2("Heimdall", "Act 1 · Heimdall · the gate", "Loki's pull request never crosses the bridge", "Policy as code and attack paths on the Terraform plan · SARIF → GitHub code scanning")}
<p class="dim"><code>terraform/asgard</code>: <span class="okc">PASSED</span> ({gate['score']}/100, 0 findings, 0 attack paths).
<code>+ terraform/loki-pr</code>: <span class="badc">BLOCKED</span> ({pr_gate['score']}/100), "quick partner share + CI access (urgent, pls approve)".
The PR opens a new path from <b>any repository on GitHub</b> to admin:</p>
{''.join(_path_html(p) for p in opened)}
{_findings_table(pr_gate['findings'])}
<p class="dim">Secret scan of this repository: {r['leaks-repo']['files']} files, <span class="okc">{len(r['leaks-repo']['leaks'])} secrets</span>.</p>

{_h2("Frigg", "Act 4 · Huginn &amp; Frigg · predict", "Huginn's first flight, and Frigg's prophecy", f"Live posture {before['score']}/100 · {fb['principals']} identities · {fb['edges']} edges · {len(fb['paths'])} paths")}
<div class="two"><div>{_findings_table(before['findings'], False)}</div>
<div><table><tr><th>Severity</th><th>Resource</th><th>Drift from Terraform</th></tr>{drift_rows}</table></div></div>
{''.join(_path_html(p) for p in fb['findings'])}
<details><summary class="dim">Every path Frigg found (blast radius of each entry point)</summary>{_paths_table(fb)}</details>
<p class="note">Frigg named the attack before it happened, and the one statement to delete:
<code>{escape(fb['choke_points'][0]['grant']) if fb['choke_points'] else '—'}</code>. The ticket was still in the backlog.</p>

{_h2("Muninn", "Acts 5–6 · Loki &amp; Muninn · attack and detect", "Loki attacks, Muninn remembers", f"{d['events']} CloudTrail records → {d['alerts']} alerts → 1 incident ({escape(inc['id'])})")}
<p class="dim">How Loki got in: a bot scanning public GitHub found <code>{escape(leak[0]['title'] if leak else '')}</code> {escape(leak[0]['preview'] if leak else '')} in
<code>hodr-dotfiles/{escape(leak[0]['file'] if leak else '')}</code>. {('Then he walked Frigg’s ' + escape(d['predicted_paths_walked'][0]['path']) + ', exactly as predicted.') if d['predicted_paths_walked'] else ''}</p>
<table><tr><th>Time (UTC)</th><th>ATT&amp;CK</th><th>Loki did</th><th>Muninn detected</th><th>With Gleipnir</th></tr>{''.join(timeline)}</table>
{_h2("Muninn", "MITRE ATT&amp;CK", "Every technique, by tactic", f"Techniques seen in {escape(inc['id'])}")}
<div class="matrix">{matrix}</div>

{_h2("Thor", "Act 7 · Thor · respond", "Thor's playbook", "NIST 800-61: preserve → contain → repair → verify → eradicate")}
<table><tr><th>Phase</th><th>Action</th><th>Target</th><th>Result</th><th>t+</th></tr>{thor_rows}</table>
<h3>Proof of containment <small class="dim">Loki retries every key he has</small></h3>
<table><tr><th>Identity</th><th>Access key</th><th>Call</th><th>Result</th></tr>{replay_rows}</table>

{_h2("Mimir", "Act 8 · Mimir · recover", "Mimir restores the vault", "S3 versioning · SHA-256 ledger")}
<div class="kpis" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr))"><div class="kpi good"><b>{len(rec['restored'])}</b><span>objects restored from older versions</span></div>
<div class="kpi good"><b>{rec['verified']}/{rec['objects']}</b><span>SHA-256 match the ledger</span></div>
<div class="kpi good"><b>{rec['rpo_objects_lost']}</b><span>objects lost (RPO)</span></div>
<div class="kpi good"><b>{rec['rto_ms']} ms</b><span>recovery time (RTO)</span></div>
<div class="kpi"><b>{len(rec['removed'])}</b><span>ransom note removed (kept as a version for evidence)</span></div></div>

{_h2("Gleipnir", "Act 9 · Gleipnir · prevent", "Guardrails, proven before rollout", f"The real trail replayed through {len(g['guardrails'])} SCPs · {g['attack_calls'] + g['legit_calls']} calls")}
<table><tr><th>Guardrail (SCP)</th><th>Size</th><th>Attack calls blocked</th><th>Legit calls broken</th><th>First thing it stops</th></tr>{guard_rows}</table>
<p class="note">All of them together: <b class="okc">{g['attack_blocked']}/{g['attack_calls']}</b> attack calls denied
(let through: {escape(', '.join(g['attack_let_through']) or 'nothing')}, which no policy can deny) and
<b class="okc">{g['legit_broken']}/{g['legit_calls']}</b> legitimate calls broken. Frigg with the guardrails: {g['paths_open_with']} of
{g['paths_open_without']} dangerous paths still open.</p>

{_h2("Huginn", "Act 10 · Huginn · verify", "Huginn's second flight", f"terraform plan -detailed-exitcode = {s['posture_after']['terraform_exit_code']}")}
<p class="dim">On-call opened SSH to 0.0.0.0/0 from the console "just for a minute". It lasted {_dur(ops['time_to_remediate_seconds'])}:</p>
<table><tr><th>Step</th><th>What</th></tr>{ops_rows}</table>
<p>Live posture <span class="okc">{after['score']}/100</span>, {len(after['findings'])} findings, {len(after['drift'])} drift,
{len(fa['findings'])} dangerous attack paths. Asgard matches its code again.</p>

{_h2("Norns", "Act 11 · The Norns · govern", "Compliance as code", "Every control evidenced by an automated check from this run")}
<div class="kpis">{comp_bars}</div>
<details><summary class="dim">Control by control, before and after the incident</summary>
<table><tr><th>Framework</th><th>Control</th><th>Title</th><th>Before</th><th>After</th><th>Evidence</th></tr>{''.join(comp_rows)}</table></details>
<p class="dim">Evidence pack: every report of this run is SHA-256 hashed into <code>manifest.json</code>; <code>bifrost verify-evidence</code> re-checks it.</p>

<footer>{brand.mark(18, "foot", label=None)} Bifröst · Terraform · AWS (moto emulator) · Python · GitHub Actions · reports in <code>runtime/reports/</code>
(postmortem.md, compliance.md, SARIF, JSON) · <a href="https://github.com/danielguillaumont/bifrost">source</a></footer>
</main></body></html>
"""


# --------------------------------------------------------------------------
# Ragnarök scorecard (bifrost ragnarok)
# --------------------------------------------------------------------------
UNSEEN_TAG = '<span class="tag none">unseen, unblocked</span>'
SCORE_CSS = """
.chain{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:10px 0 18px;counter-reset:step}
.step{position:relative;background:var(--surface-1);border:1px solid var(--line-1);border-radius:10px;padding:10px 12px 12px;font-size:12.5px;line-height:1.45;counter-increment:step}
.step::before{content:counter(step,decimal-leading-zero);position:absolute;top:10px;right:12px;font:600 10px/1 var(--font-mono);color:var(--text-3)}
.step b{display:block;font:600 11.5px/1.2 var(--font-mono);color:var(--text-2)}.step > span{display:block;margin:5px 0 8px;color:var(--text-1)}
.step.goal{border-color:rgb(255 180 84/45%);background:linear-gradient(180deg,var(--watch-soft),var(--surface-1) 70%)}
.step.goal b::after{content:" · objective";color:var(--watch);font-family:var(--font-sans);font-weight:600}
.tag{display:inline-flex;align-items:center;gap:5px;font:500 10.5px/1 var(--font-mono);font-stretch:87.5%;border-radius:6px;padding:4px 7px;margin:4px 4px 0 0;background:var(--surface-3);color:var(--text-2);max-width:100%;overflow-wrap:anywhere;line-height:1.3}
.tag::before{content:"";width:6px;height:6px;flex:none;background:currentColor}
.tag.blk{background:var(--pass-soft);color:var(--pass)}.tag.blk::before{border-radius:1px}
.tag.det{background:var(--low-soft);color:var(--low)}.tag.det::before{border-radius:50%}
.tag.none::before{background:none;border:1px solid currentColor;border-radius:50%}
.tag i{font-style:normal;color:var(--watch);font-weight:700}
.vs{display:block;margin-top:4px;color:var(--text-3);font-size:12px}
.kpi small{color:var(--text-3)}
main h3 small{display:block;margin-top:6px;line-height:1.5}main h3 small code{font-size:.92em}
@media(max-width:1000px){.chain{grid-template-columns:repeat(2,minmax(0,1fr))}}
.legend{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:-6px 0 8px;font-size:13px;color:var(--text-2)}
"""


def _ratio(n: int, d: int) -> str:
    return f"{n}/{d}"


def _least_privilege(rows: list[dict]) -> str:
    """Víðarr: each foothold trimmed to its legitimate use, and what that cut alone would have done."""
    if not rows:
        return ""
    body = []
    for r in rows:
        cut = (f"<code>{escape(', '.join(a for s in r['policy']['Statement'] for a in s['Action']))}</code>"
               if r["policy"] else "<b>disable it</b> <span class='dim'>(no legitimate use)</span>")
        paths = f"{len(r['paths_before'])} → {len(r['paths_after'])}"
        body.append(f"<tr><td><b>{escape(r['scenario'])}</b></td><td><code>{escape(r['name'])}</code></td>"
                    f"<td class='num'>{r['calls']}</td><td class='num'>{len(r['unused'])}/{len(r['granted'])}</td><td>{cut}</td>"
                    f"<td class='num'>{len(r['legit_broken'])}</td><td class='num'>{paths}</td>"
                    f"<td>{'<span class=okc>✔</span> yes' if r['prevented'] else '<span class=badc>✘</span> no'}</td></tr>")
    prevented = sum(r["prevented"] for r in rows)
    return (_h2("Víðarr", "Least privilege · proved by replay", "Trim every foothold to what it actually used",
                f"Built from the benign half of the trail only; {prevented} of {len(rows)} attacks would have failed on the cut alone")
            + "<table><tr><th></th><th>Identity</th><th>Calls used</th><th>Unused</th><th>Minimal policy</th>"
              "<th>Broken</th><th>Paths</th><th>Stops it</th></tr>" + "".join(body) + "</table>"
            + "<p class='dim'><b>Calls used</b>: allowed calls in the benign trail. <b>Unused</b>: granted action patterns "
              "never used. <b>Broken</b>: legitimate calls the minimal policy would deny (replayed through Forseti). "
              "<b>Paths</b>: critical/high Frigg attack paths from the identity, before → after.</p>"
            + "<p class='note'>A cut that stops nothing is still an answer: stolen credentials that use exactly the permissions "
              "the app needs (R2) are a network problem, which SCP 06 solves.</p>")


def _einherjar(result: dict | None) -> str:
    """Frigg against pathfinding.cloud: the whole catalogue, and twins that must not be flagged."""
    if not result:
        return ""
    import json
    from importlib import resources as pkg

    s = result["summary"]
    try:
        base = json.loads((pkg.files("bifrost") / "data" / "einherjar-baseline-v5.json").read_text(encoding="utf-8"))
        before = {c: v["found"] for c, v in base["by_category"].items()}
        base_found = base["summary"]["found"]
    except (FileNotFoundError, KeyError, ValueError):
        before, base_found = {}, None
    names = {"self-escalation": "Writes itself more access", "principal-access": "Takes over another user or role",
             "new-passrole": "Passes a role to a service that runs its code", "existing-passrole": "Hijacks a workload already running as a role"}
    cats = "".join(f"<tr><td>{escape(names.get(c, c))}<br><span class='dim mono'>{escape(c)}</span></td>"
                   f"<td class='num'>{before.get(c, '—')}/{v['paths']}</td><td class='num'><b>{v['found']}/{v['paths']}</b></td></tr>"
                   for c, v in sorted(result["by_category"].items(), key=lambda kv: -kv[1]["paths"]))
    rows = []
    for r in result["paths"]:
        bad = [n for n in r["negatives"] if n["flagged"]]
        state = ("<span class='okc'>✔</span> found" if r["status"] == "found" else f"<span class='badc'>✘</span> {escape(r['status'])}")
        rows.append(f"<tr><td class='mono'>{escape(r['id'])}</td><td><code>{escape(r['name'])}</code></td>"
                    f"<td style='white-space:nowrap'>{state}</td><td class='num'>{len(r['negatives']) - len(bad)}/{len(r['negatives'])}</td></tr>")
    cat = result["catalogue"]
    was = f"; Frigg as released in v5.0.0 found {base_found}" if base_found is not None else ""
    return (_h2("Einherjar", "Einherjar · an outside answer key",
                f"{s['found']}/{s['paths']} catalogued escalation paths found, {s['false_positives']} false positives",
                f"Every AWS path in pathfinding.cloud @{escape(cat['commit'][:7])}{was}")
            + "<table><tr><th>Technique family</th><th>v5.0</th><th>Now</th></tr>" + cats + "</table>"
            + f"<p class='dim'>Each path is a generated account with exactly the permissions the catalogue lists. "
              f"{s['found_scoped']}/{s['paths']} are also found when those permissions are scoped the least-privilege way. "
              f"Each also has negative twins that must <b>not</b> be flagged: a permission removed, the same permission denied "
              f"by an SCP, PassRole limited to another service, or the role trusting a different one "
              f"({s['negatives'] - s['false_positives']}/{s['negatives']} clean). The account builder reads the catalogue; "
              f"Frigg never does. Data: <a href='{escape(cat['source'])}'>pathfinding.cloud</a> (Datadog, Apache-2.0).</p>"
            + "<details><summary>Every path</summary><table><tr><th>Id</th><th>Permissions</th><th>Frigg</th><th>Twins clean</th></tr>"
            + "".join(rows) + "</table></details>")


def _valkyrie(result: dict | None) -> str:
    """Muninn against real CloudTrail recordings of attacks, and against a library it wasn't written for."""
    if not result:
        return ""
    import json
    from importlib import resources as pkg

    def data(name: str) -> dict:
        try:
            return json.loads((pkg.files("bifrost") / "data" / name).read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            return {}

    s, src = result["summary"], result["source"]
    base, unseen = data("valkyrie-baseline-v6.json"), data("valkyrie-unseen.json")
    before = base.get("by_tactic", {})
    was = f"; Muninn as released in v6.0.0 recognized {base['summary']['recognized']}" if base else ""
    tactics = "".join(f"<tr><td>{escape(t.replace('-', ' ').capitalize())}</td>"
                      f"<td class='num'>{before.get(t, {}).get('recognized', '—')}/{c['recordings']}</td>"
                      f"<td class='num'><b>{c['recognized']}/{c['recordings']}</b></td></tr>"
                      for t, c in sorted(result["by_tactic"].items(), key=lambda kv: -kv[1]["recordings"]))
    states = {"recognized": "<span class='okc'>✔</span> recognized", "newcomer": "<span class='badc'>✘</span> only as a stranger's key",
              "missed": "<span class='badc'>✘</span> missed", "no recording": "<span class='dim'>no recording published</span>"}
    rows = []
    for r in result["techniques"]:
        clean = sum(not t["flagged"] for t in r["twins"])
        quiet = f"{clean}/{len(r['twins'])}" if r["twins"] else "—"
        by = ", ".join(f"<span title='{escape(result['titles'].get(i, ''))}'>{escape(i)}</span>" for i in r["by"])
        rows.append(f"<tr><td>{escape(r['name'])}</td><td style='white-space:nowrap'>{states[r['status']]}</td>"
                    f"<td class='mono'>{by}</td><td class='num'>{quiet}</td></tr>")
    honest = ""
    if unseen:
        v6, first, now = unseen["v6"], unseen["first_look"], unseen["now"]
        honest = (f"<p class='note'>Muninn's newest detections were written with these recordings open, so the score above says "
                  f"<b>covered</b>, not <b>unbeatable</b>. The fairer test is a library nobody had looked at: Splunk's attack_data, "
                  f"scored with the detections frozen before it was opened. v6 recognized {v6['recognized']} of {v6['recordings']}, the new Muninn "
                  f"<b>{first['recognized']} of {first['recordings']}</b>. After closing the gaps worth closing it is "
                  f"{now['recognized']}. Some of what is left is everyday calls not worth waking anyone for; some, such as bulk log "
                  f"reads and network ACL changes, are real gaps.</p>")
    return (_h2("Valkyrie", "Valkyrie · recordings of real attacks",
                f"{s['recognized']}/{s['recordings']} recorded attacks recognized, {s['false_positives']} false positives",
                f"What CloudTrail wrote when Stratus Red Team @{escape(src['commit'][:7])} ran against a real AWS account{was}")
            + "<table><tr><th>Tactic</th><th>v6.0</th><th>Now</th></tr>" + tactics + "</table>" + honest
            + f"<p class='dim'>Names that give the tool away are removed first, and an alert only counts if the same key doing "
              f"harmless work from the same address does not raise it. {s['twins']} innocent twins (the same call made by the "
              f"pipeline, inside the account, or once instead of fifty times) must raise nothing "
              f"({s['twins'] - s['false_positives']}/{s['twins']} quiet). Data: <a href='{escape(src['source'])}'>Stratus Red Team</a> "
              f"(Datadog, Apache-2.0).</p>"
            + "<details><summary>Every technique</summary><table><tr><th>Technique</th><th>Muninn</th><th>By</th><th>Twins quiet</th></tr>"
            + "".join(rows) + "</table></details>")


def _drill(result: dict | None) -> str:
    """The Gjallarhorn drill: hostile pull requests against the gate itself."""
    if not result:
        return ""
    body = []
    for c in result["cases"]:
        state = ("<span class='dim'>skipped</span>" if c["skipped"] else
                 "<span class='okc'>✔</span> stopped" if c["stopped"] else "<span class='badc'>✘</span> got through")
        body.append(f"<tr><td><b>{escape(c['id'])}</b></td><td><b>{escape(c['title'])}</b><br>"
                    f"<span class='dim'>{escape(c['technique'])}</span></td><td>{escape(c['layer'])}</td><td style='white-space:nowrap'>{state}</td></tr>")
    return (_h2("Gjallarhorn", "Attacks on the gate itself", f"{result['stopped']}/{result['ran']} hostile pull requests stopped",
                "Code that runs during terraform plan, stolen tokens, forged verdicts: each must be stopped by a named layer")
            + "<table><tr><th></th><th>Attack</th><th>Stopped by</th><th></th></tr>" + "".join(body) + "</table>")


def scorecard(report: dict) -> str:
    cur, base = report["current"], report["baseline"]
    prev = report.get("previous") or base
    cs, bs, ps = cur["summary"], base["summary"], prev["summary"]
    n = cs["scenarios"]
    words = {6: "Six", 7: "Seven", 8: "Eight", 9: "Nine", 10: "Ten"}
    count = words.get(n, str(n))

    def kpi(title, key, good, total=None, hint=""):
        def r(s):
            return _ratio(s[key], s[total] if total else n) if total != "" else str(s[key])
        return (f'<div class="kpi {"good" if good else "bad"}"><span class="label">{title}</span><b>{r(cs)}</b>'
                f'<small>v3.0: {r(bs)} · v5.0: {r(ps)}{hint}</small></div>')

    kpis = "".join([
        kpi("Predicted by Frigg", "predicted", cs["predicted"] >= ps["predicted"]),
        kpi("Prevented by Gleipnir", "prevented", cs["prevented"] == n),
        kpi("Detected by Muninn", "detected", cs["detected"] == n),
        kpi("Detected before the objective", "detected_before_objective", cs["detected_before_objective"] == n),
        kpi("Attack steps detected", "steps_detected", True, "steps"),
        kpi("Paged in real time", "paged", True),
        kpi("False-positive alerts", "false_positives", cs["false_positives"] == 0, "", f" · {cs['alerts']} alerts now"),
        kpi("Benign calls broken", "benign_broken", cs["benign_broken"] == 0, "benign_events"),
    ])

    def yes(ok: bool, text: str) -> str:
        return f'<span class="{"okc" if ok else "badc"}">{"✔" if ok else "✘"}</span> {escape(text)}'

    rows, chains = [], []
    for b, v5, c in zip(base["scenarios"], prev["scenarios"], cur["scenarios"], strict=True):
        pv = c["predict"]["verdict"]
        def layers(s):
            p = s["predict"]["verdict"]
            return [
                (p == "flagged", p),
                (s["prevented"], f"step {s['prevented_at']} · {', '.join(s['prevented_by'])}" if s["prevented"] else "no"),
                (s["detected"], (f"step {s['detected_at']} · {', '.join(s['detected_by'])}" if s["detected"] else "no")
                 + (" · paged" if s["paged"] else "")),
            ]
        cells = [f"{yes(*now)}<span class='vs'>v3.0 {'✔' if old[0] else '✘'} · v5.0 {'✔' if mid[0] else '✘'}</span>"
                 for now, mid, old in zip(layers(c), layers(v5), layers(b), strict=True)]
        rows.append(f"<tr><td><b>{c['id']}</b></td><td><b>{escape(c['name'])}</b><br><span class='dim'>foothold "
                    f"<code>{escape(c['foothold'])}</code> → <code>{escape(c['objective'])}</code></span></td>"
                    + "".join(f"<td>{x}</td>" for x in cells) + "</tr>")
        steps = []
        for sb, sc in zip(b["steps"], c["steps"], strict=True):
            tags = "".join(f'<span class="tag blk">{escape(g)}{" <i>new</i>" if g not in sb["blocked_by"] else ""}</span>' for g in sc["blocked_by"])
            tags += "".join(f'<span class="tag det">{escape(d)}{" <i>new</i>" if d not in sb["detected_by"] else ""}</span>'
                            for d in sc["detected_by"])
            steps.append(f'<div class="step{" goal" if sc["objective"] else ""}"><b>{escape(sc["technique"])}</b>'
                         f'<span>{escape(sc["what"])}</span>{tags or UNSEEN_TAG}</div>')
        flagged = f' · Frigg: <code>{escape(c["predict"]["path"])}</code>' if c["predict"]["path"] else ""
        chains.append(f"<h3><span class='faint mono'>{c['id']}</span> {escape(c['name'])} <small class='dim'>from <code>{escape(c['source_ip'])}</code>"
                      f"{flagged} ({escape(pv)})</small></h3><p class='dim'>{escape(c['story'])}</p>"
                      f"<div class='chain'>{''.join(steps)}</div>")

    tech = []
    old = {t["technique"]: t for t in report.get("techniques_baseline", [])}
    for t in report["techniques"]:
        o = old.get(t["technique"], {"blocked": 0, "detected": 0})
        tech.append(f"<tr><td>{escape(t['tactic'])}</td><td><code>{escape(t['technique'])}</code></td><td>{t['uses']}</td>"
                    f"<td>{t['blocked']} <span class='dim'>(v3.0: {o['blocked']})</span></td>"
                    f"<td>{t['detected']} <span class='dim'>(v3.0: {o['detected']})</span></td></tr>")
    fps = "".join(f"<li><code>{escape(a['detection'])}</code> {escape(a['summary'])}</li>" for a in cur["false_positives"])
    least = _least_privilege(report.get("least_privilege") or [])
    bench = _einherjar(report.get("einherjar")) + _valkyrie(report.get("valkyrie"))
    gate = _drill(report.get("drill"))
    inv, binv, pinv = cur["inventory"], base["inventory"], prev["inventory"]
    return f"""<!DOCTYPE html>
<html lang="en"><head>{brand.head("Ragnarök · Bifröst control validation", f"{count} attack scenarios, every control layer scored: predict, prevent, detect, precision.", CSS + SCORE_CSS)}</head><body>
{_top("Ragnarök", [("Raw JSON", "ragnarok.json"), ("Markdown", "ragnarok.md"), ("Source", "https://github.com/danielguillaumont/bifrost")])}
<main><div class="hero">
<div class="eyebrow bare"><span class="rune">ᚱ</span>Ragnarök · control validation scorecard</div>
<h1 style="margin-top:14px">Does any of it actually work?</h1>
<p class="sub">{count} attack scenarios detonated against a fresh Asgard, between benign traffic: {report['trail_events']} CloudTrail
records, each labelled attack or benign by its source. Every layer is scored on the same trail three times: with the controls
that shipped in v3.0 ({binv['detections']} detections, {binv['scps']} SCPs), in v5.0 ({pinv['detections']} detections,
{pinv['scps']} SCPs) and today's ({inv['detections']} detections, {inv['scps']} SCPs, {inv['rcps']} RCP).</p>
<div class="meta"><span>generated <b>{escape(report['generated'][:19].replace('T', ' '))} UTC</b></span><span><b>{n}</b> scenarios</span>
<span><b>{report['trail_events']}</b> labelled records</span><span>by <b>bifrost ragnarok</b></span></div></div>
<div class="kpis">{kpis}</div>

{_h2("Ragnarök", "Scenarios · three layers", f"{count} attacks, scored layer by layer", "Current controls, with the v3.0 and v5.0 results on the same trail underneath")}
<table><tr><th></th><th>Scenario</th><th>Predict · Frigg</th><th>Prevent · Gleipnir SCP replay</th><th>Detect · Muninn</th></tr>
{''.join(rows)}</table>

{_h2("Loki", "Kill chains · step by step", "Where each attack is stopped and seen")}
<div class="legend"><span class="tag blk">guardrail that denies the step</span><span class="tag det">detection that fires on it</span><span class="tag"><i>new</i>&nbsp;not in v3.0</span></div>
{''.join(chains)}

{_h2("Muninn", "MITRE ATT&amp;CK", "Technique coverage", "Steps blocked and detected per technique")}
<table><tr><th>Tactic</th><th>Technique</th><th>Uses</th><th>Blocked</th><th>Detected</th></tr>{''.join(tech)}</table>
{f'<h2>False positives</h2><ul>{fps}</ul>' if fps else '<p class="note">0 false positives: no alert touched a benign record (pipeline re-applies, the app, the scanner, engineers on the VPN).</p>'}

{bench}
{least}
{gate}
{_h2("Norns", "Method", "How it is scored")}
<p class="dim"><b>Predict</b>: Frigg's attack-path analysis of the live account (taken after the weaknesses are planted, before any attack)
has a critical/high path from the scenario's foothold to its objective (“exposure”: the foothold can reach it directly, no escalation).
<b>Prevent</b>: every attack record is replayed through the SCPs; the scenario counts as prevented if a step at or before the objective is denied.
<b>Detect</b>: Muninn runs over the whole trail; an alert counts for every step whose records it contains.
<b>Precision</b>: an alert with no attack record is a false positive, and every benign call must still be allowed.
CI fails if any scenario the v3.0 or v5.0 controls caught stops being caught, or if precision drops.</p>
<footer>{brand.mark(18, "foot", label=None)} Bifröst · <code>bifrost ragnarok</code> · <a href="ragnarok.json">raw JSON</a> ·
<a href="ragnarok.md">Markdown</a></footer>
</main></body></html>"""

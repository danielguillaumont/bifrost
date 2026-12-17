"""Hliðskjálf: Odin's high seat, from which he can see all nine realms.

Writes two things at the end of the saga, from the JSON reports of the run:
  - postmortem.md   a blameless post-incident review, told by the three Norns:
                    Urðr (what happened), Verðandi (what we did), Skuld (what we will change)
  - index.html      a single-file dashboard of the whole run
"""

from __future__ import annotations

from html import escape

from . import muninn

SEV_CLASS = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "low", "exception": "low"}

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

CSS = """
:root{--bg:#0b1020;--panel:#121a2e;--panel2:#18223b;--ink:#e6ebf5;--dim:#93a0b8;--line:#25314d;
--accent:#7dd3fc;--gold:#f5c76b;--ok:#4ade80;--crit:#f472b6;--high:#f87171;--med:#fbbf24;--low:#60a5fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:28px;margin:0}h2{font-size:19px;margin:34px 0 12px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
h2 small{color:var(--dim);font-weight:400;font-size:14px}
.sub{color:var(--dim);margin:4px 0 22px}.rune{color:var(--gold)}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi b{display:block;font-size:24px;margin:2px 0}.kpi span{color:var(--dim);font-size:13px}
.kpi.good b{color:var(--ok)}.kpi.bad b{color:var(--high)}.kpi.gold b{color:var(--gold)}
.acts{display:grid;grid-template-columns:repeat(11,1fr);gap:6px;margin-top:22px}
.act{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px;font-size:11.5px;min-height:100px}
.act i{font-style:normal;color:var(--gold);font-weight:700}.act b{display:block;font-size:12.5px}
.act em{display:inline-block;font-style:normal;font-size:10.5px;padding:1px 6px;border-radius:99px;background:var(--panel2);color:var(--accent);margin:3px 0}
.act.loki{border-color:#7f1d1d;background:#1f1020}.act.loki i{color:var(--high)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden;font-size:13.5px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--panel2);color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:0}td:nth-child(2) code{white-space:nowrap}code{font:12.5px ui-monospace,Consolas,monospace;color:var(--accent)}
.sev{display:inline-block;min-width:64px;text-align:center;font-size:11px;font-weight:700;border-radius:6px;padding:2px 6px;text-transform:uppercase}
.crit{background:#4a1238;color:var(--crit)}.high{background:#451a1a;color:var(--high)}.med{background:#45350f;color:var(--med)}.low{background:#132c4d;color:var(--low)}
.okc{color:var(--ok);font-weight:600}.badc{color:var(--high);font-weight:600}.dim{color:var(--dim)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.matrix{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.tac{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px}
.tac h4{margin:0 0 8px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.04em}
.tech{background:#3b1530;border:1px solid #6b2152;border-radius:8px;padding:6px 8px;font-size:12px;margin-bottom:6px}
.tech b{color:var(--crit)}.tech span{display:block;color:var(--ink)}
.note{background:var(--panel);border-left:3px solid var(--gold);padding:10px 14px;border-radius:8px;color:var(--dim);margin-top:12px}
.path{display:flex;flex-wrap:wrap;align-items:center;gap:8px;background:var(--panel);border:1px solid #6b2152;border-radius:12px;padding:14px;margin:10px 0}
.node{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:6px 10px;font-weight:600}
.node.entry{border-color:var(--gold);color:var(--gold)}.node.sink{border-color:var(--crit);color:var(--crit)}
.hop{color:var(--dim);font-size:12px;text-align:center}.hop code{display:block}
.bar{height:10px;background:var(--panel2);border-radius:99px;overflow:hidden;margin-top:8px}.bar i{display:block;height:100%;background:var(--ok)}
footer{margin-top:40px;color:var(--dim);font-size:13px}
@media(max-width:1000px){.kpis{grid-template-columns:repeat(2,1fr)}.acts{grid-template-columns:repeat(4,1fr)}.two{grid-template-columns:1fr}.matrix{grid-template-columns:repeat(2,1fr)}}
"""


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
    parts = [f'<span class="node entry">{escape(p["entry"])}</span>', '<span class="hop">→</span>',
             f'<span class="node">{escape(p["start"])}</span>']
    for h in p["hops"]:
        parts.append(f'<span class="hop">{escape(h["via"])}<code>{escape(h["technique"])}</code></span>')
        parts.append(f'<span class="node{" sink" if h["to"] == "ADMIN" else ""}">{escape(h["to"])}</span>')
    if p["sink"] != "admin":
        parts += ['<span class="hop">→</span>', f'<span class="node sink">{escape(p["sink_title"])}</span>']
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
        ("bad", "BLOCKED", f"Loki's PR · {s['gate']['loki_pr']['blocking']} blocking · {s['gate']['loki_pr']['new_attack_paths']} new attack path"),
        ("gold", f"{len(d['predicted_paths_walked'])}/{len(fb['findings'])}", "predicted attack paths walked by Loki"),
        ("bad", f"{d['alerts']} alerts", f"→ 1 incident · {len(d['techniques'])} ATT&CK techniques"),
        ("good", _dur(response["time_to_contain_seconds"]), "to contain · attacker keys denied"),
        ("good", f"{rec['verified']}/{rec['objects']}", f"restored &amp; SHA-256 verified · RPO {rec['rpo_objects_lost']}"),
        ("good", f"{g['attack_blocked']}/{g['attack_calls']}", f"attack calls the guardrails stop · {g['legit_broken']} legit broken"),
        ("good", f"{s['posture_before']['score']} → {s['posture_after']['score']}", "live posture · 0 drift · 0 attack paths"),
        ("good", f"{cis['passed']}/{cis['automated']} · {nist['passed']}/{nist['automated']}", "CIS v3.0.0 · NIST 800-53 automated controls"),
    ]
    kpi_html = "".join(f'<div class="kpi {c}"><b>{v}</b><span>{t}</span></div>' for c, v, t in kpis)
    acts_html = "".join(
        f'<div class="act{" loki" if god == "Loki" else ""}"><i>Act {n}</i><b>{god}</b><em>{csf}</em><br>{escape(what)}</div>'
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
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hliðskjálf · Bifröst saga</title><style>{CSS}</style></head><body><main>
<h1><span class="rune">ᛒ</span> Hliðskjálf <span class="dim" style="font-weight:400">· the Bifröst saga</span></h1>
<p class="sub">One run of <code>bifrost saga</code>: gate → deploy → predict → attack → detect → respond → recover → prevent → verify → prove.
Local AWS emulator, IAM enforced, every API call audited. Run {escape(s['started'][:19].replace('T', ' '))} UTC ·
{s['duration_seconds']} s · {s['trail_events']} audited API calls.</p>
<div class="kpis">{kpi_html}</div>
<div class="acts">{acts_html}</div>

<h2>Act 1 · Heimdall blocks Loki's pull request <small>policy as code + attack paths on the Terraform plan · SARIF → GitHub code scanning</small></h2>
<p class="dim"><code>terraform/asgard</code>: <span class="okc">PASSED</span> ({gate['score']}/100, 0 findings, 0 attack paths).
<code>+ terraform/loki-pr</code>: <span class="badc">BLOCKED</span> ({pr_gate['score']}/100), "quick partner share + CI access (urgent, pls approve)".
The PR opens a new path from <b>any repository on GitHub</b> to admin:</p>
{''.join(_path_html(p) for p in opened)}
{_findings_table(pr_gate['findings'])}
<p class="dim">Secret scan of this repository: {r['leaks-repo']['files']} files, <span class="okc">{len(r['leaks-repo']['leaks'])} secrets</span>.</p>

<h2>Act 4 · Huginn's first flight, and Frigg's prophecy <small>live posture {before['score']}/100 · {fb['principals']} identities · {fb['edges']} edges · {len(fb['paths'])} paths</small></h2>
<div class="two"><div>{_findings_table(before['findings'], False)}</div>
<div><table><tr><th>Severity</th><th>Resource</th><th>Drift from Terraform</th></tr>{drift_rows}</table></div></div>
{''.join(_path_html(p) for p in fb['findings'])}
<details><summary class="dim">Every path Frigg found (blast radius of each entry point)</summary>{_paths_table(fb)}</details>
<p class="note">Frigg named the attack before it happened, and the one statement to delete:
<code>{escape(fb['choke_points'][0]['grant']) if fb['choke_points'] else '—'}</code>. The ticket was still in the backlog.</p>

<h2>Acts 5–6 · Loki attacks, Muninn remembers <small>{d['events']} CloudTrail records → {d['alerts']} alerts → 1 incident ({escape(inc['id'])})</small></h2>
<p class="dim">How Loki got in: a bot scanning public GitHub found <code>{escape(leak[0]['title'] if leak else '')}</code> {escape(leak[0]['preview'] if leak else '')} in
<code>hodr-dotfiles/{escape(leak[0]['file'] if leak else '')}</code>. {('Then he walked Frigg’s ' + escape(d['predicted_paths_walked'][0]['path']) + ', exactly as predicted.') if d['predicted_paths_walked'] else ''}</p>
<table><tr><th>Time (UTC)</th><th>ATT&amp;CK</th><th>Loki did</th><th>Muninn detected</th><th>With Gleipnir</th></tr>{''.join(timeline)}</table>
<h2>MITRE ATT&amp;CK coverage <small>techniques seen in {escape(inc['id'])}, by tactic</small></h2>
<div class="matrix">{matrix}</div>

<h2>Act 7 · Thor's playbook <small>NIST 800-61: preserve → contain → repair → verify → eradicate</small></h2>
<table><tr><th>Phase</th><th>Action</th><th>Target</th><th>Result</th><th>t+</th></tr>{thor_rows}</table>
<h2>Proof of containment <small>Loki retries every key he has</small></h2>
<table><tr><th>Identity</th><th>Access key</th><th>Call</th><th>Result</th></tr>{replay_rows}</table>

<h2>Act 8 · Mimir restores the vault <small>S3 versioning · SHA-256 ledger</small></h2>
<div class="kpis" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr))"><div class="kpi good"><b>{len(rec['restored'])}</b><span>objects restored from older versions</span></div>
<div class="kpi good"><b>{rec['verified']}/{rec['objects']}</b><span>SHA-256 match the ledger</span></div>
<div class="kpi good"><b>{rec['rpo_objects_lost']}</b><span>objects lost (RPO)</span></div>
<div class="kpi good"><b>{rec['rto_ms']} ms</b><span>recovery time (RTO)</span></div>
<div class="kpi"><b>{len(rec['removed'])}</b><span>ransom note removed (kept as a version for evidence)</span></div></div>

<h2>Act 9 · Gleipnir, proven before rollout <small>the real trail replayed through {len(g['guardrails'])} SCPs · {g['attack_calls'] + g['legit_calls']} calls</small></h2>
<table><tr><th>Guardrail (SCP)</th><th>Size</th><th>Attack calls blocked</th><th>Legit calls broken</th><th>First thing it stops</th></tr>{guard_rows}</table>
<p class="note">All of them together: <b class="okc">{g['attack_blocked']}/{g['attack_calls']}</b> attack calls denied
(let through: {escape(', '.join(g['attack_let_through']) or 'nothing')}, which no policy can deny) and
<b class="okc">{g['legit_broken']}/{g['legit_calls']}</b> legitimate calls broken. Frigg with the guardrails: {g['paths_open_with']} of
{g['paths_open_without']} dangerous paths still open.</p>

<h2>Act 10 · Huginn's second flight <small>terraform plan -detailed-exitcode = {s['posture_after']['terraform_exit_code']}</small></h2>
<p class="dim">On-call opened SSH to 0.0.0.0/0 from the console "just for a minute". It lasted {_dur(ops['time_to_remediate_seconds'])}:</p>
<table><tr><th>Step</th><th>What</th></tr>{ops_rows}</table>
<p>Live posture <span class="okc">{after['score']}/100</span>, {len(after['findings'])} findings, {len(after['drift'])} drift,
{len(fa['findings'])} dangerous attack paths. Asgard matches its code again.</p>

<h2>Act 11 · Compliance as code <small>every control evidenced by an automated check from this run</small></h2>
<div class="kpis">{comp_bars}</div>
<details><summary class="dim">Control by control, before and after the incident</summary>
<table><tr><th>Framework</th><th>Control</th><th>Title</th><th>Before</th><th>After</th><th>Evidence</th></tr>{''.join(comp_rows)}</table></details>
<p class="dim">Evidence pack: every report of this run is SHA-256 hashed into <code>manifest.json</code>; <code>bifrost verify-evidence</code> re-checks it.</p>

<footer>Bifröst · Terraform · AWS (moto emulator) · Python · GitHub Actions · reports in <code>runtime/reports/</code>
(postmortem.md, compliance.md, SARIF, JSON) · <a style="color:var(--accent)" href="https://github.com/danielguillaumont/bifrost">source</a></footer>
</main></body></html>
"""


# --------------------------------------------------------------------------
# Ragnarök scorecard (bifrost ragnarok)
# --------------------------------------------------------------------------
SCORE_CSS = """
.chain{display:flex;flex-wrap:wrap;gap:6px;align-items:stretch;margin:6px 0 14px}
.step{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 10px;font-size:12px;min-width:150px;flex:1}
.step b{display:block;color:var(--accent);font:12px ui-monospace,Consolas,monospace}.step span{display:block;margin:2px 0 6px}
.step.goal{border-color:var(--gold)}.step.goal b::after{content:" · objective";color:var(--gold);font-family:system-ui}
.step .tag,.tag{display:inline-block;font-size:10.5px;border-radius:99px;padding:1px 7px;margin:2px 3px 0 0;background:var(--panel2);color:var(--dim)}
.tag.blk{background:#123524;color:var(--ok)}.tag.det{background:#132c4d;color:var(--low)}.tag.new{background:#45350f;color:var(--gold)}
.vs{color:var(--dim);font-size:12px}
.kpi small{display:block;color:var(--dim);font-size:12px}
"""


def _ratio(n: int, d: int) -> str:
    return f"{n}/{d}"


def scorecard(report: dict) -> str:
    cur, base = report["current"], report["baseline"]
    cs, bs = cur["summary"], base["summary"]
    n = cs["scenarios"]

    def kpi(title, now, before, good, hint=""):
        cls = "good" if good else "bad"
        return (f'<div class="kpi {cls}"><span>{title}</span><b>{now}</b><small>v3.0 controls: {before}{hint}</small></div>')

    kpis = "".join([
        kpi("Predicted by Frigg", _ratio(cs["predicted"], n), _ratio(bs["predicted"], n), cs["predicted"] >= bs["predicted"]),
        kpi("Prevented by Gleipnir", _ratio(cs["prevented"], n), _ratio(bs["prevented"], n), cs["prevented"] == n),
        kpi("Detected by Muninn", _ratio(cs["detected"], n), _ratio(bs["detected"], n), cs["detected"] == n),
        kpi("Detected before the objective", _ratio(cs["detected_before_objective"], n), _ratio(bs["detected_before_objective"], n),
            cs["detected_before_objective"] == n),
        kpi("Attack steps detected", _ratio(cs["steps_detected"], cs["steps"]), _ratio(bs["steps_detected"], bs["steps"]), True),
        kpi("Paged in real time", _ratio(cs["paged"], n), _ratio(bs["paged"], n), True),
        kpi("False-positive alerts", str(cs["false_positives"]), str(bs["false_positives"]), cs["false_positives"] == 0,
            f" · {cs['alerts']} alerts in all"),
        kpi("Benign calls broken", _ratio(cs["benign_broken"], cs["benign_events"]), _ratio(bs["benign_broken"], bs["benign_events"]),
            cs["benign_broken"] == 0),
    ])

    def yes(ok: bool, text: str) -> str:
        return f'<span class="{"okc" if ok else "badc"}">{"✔" if ok else "✘"}</span> {escape(text)}'

    rows, chains = [], []
    for b, c in zip(base["scenarios"], cur["scenarios"], strict=True):
        pv = c["predict"]["verdict"]
        def layers(s):
            p = s["predict"]["verdict"]
            return [
                (p == "flagged", p),
                (s["prevented"], f"step {s['prevented_at']} · {', '.join(s['prevented_by'])}" if s["prevented"] else "no"),
                (s["detected"], (f"step {s['detected_at']} · {', '.join(s['detected_by'])}" if s["detected"] else "no")
                 + (" · paged" if s["paged"] else "")),
            ]
        cells = [f"{yes(*now)}<br><span class='vs'>v3.0: {'✔' if old[0] else '✘'} {escape(old[1])}</span>"
                 for now, old in zip(layers(c), layers(b), strict=True)]
        rows.append(f"<tr><td><b>{c['id']}</b></td><td><b>{escape(c['name'])}</b><br><span class='dim'>foothold "
                    f"<code>{escape(c['foothold'])}</code> → <code>{escape(c['objective'])}</code></span></td>"
                    + "".join(f"<td>{x}</td>" for x in cells) + "</tr>")
        steps = []
        for sb, sc in zip(b["steps"], c["steps"], strict=True):
            tags = "".join(f'<span class="tag blk">⛔ {escape(g)}{" · new" if g not in sb["blocked_by"] else ""}</span>' for g in sc["blocked_by"])
            tags += "".join(f'<span class="tag det">👁 {escape(d)}{" · new" if d not in sb["detected_by"] else ""}</span>'
                            for d in sc["detected_by"])
            steps.append(f'<div class="step{" goal" if sc["objective"] else ""}"><b>{escape(sc["technique"])}</b>'
                         f'<span>{escape(sc["what"])}</span>{tags or "<span class=tag>unseen, unblocked</span>"}</div>')
        flagged = f' · Frigg: <code>{escape(c["predict"]["path"])}</code>' if c["predict"]["path"] else ""
        chains.append(f"<h3>{c['id']} · {escape(c['name'])} <small class='dim'>from <code>{escape(c['source_ip'])}</code>"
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
    inv, binv = cur["inventory"], base["inventory"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ragnarök · Bifröst control validation</title><style>{CSS}{SCORE_CSS}</style></head><body><main>
<h1><span class="rune">ᚱ</span> Ragnarök <span class="dim" style="font-weight:400">· control validation scorecard</span></h1>
<p class="sub">{n} attack scenarios detonated against a fresh Asgard, between benign traffic: {report['trail_events']} CloudTrail
records, each labelled attack or benign by its source. Every layer is scored on the same trail twice: with the controls
that shipped in v3.0 ({binv['detections']} detections, {binv['scps']} SCPs) and with today's ({inv['detections']} detections,
{inv['scps']} SCPs, {inv['rcps']} RCP). Generated {escape(report['generated'][:19].replace('T', ' '))} UTC by <code>bifrost ragnarok</code>.</p>
<div class="kpis">{kpis}</div>

<h2>Scenarios <small>current controls, with the v3.0 result on the same trail underneath</small></h2>
<table><tr><th></th><th>Scenario</th><th>Predict · Frigg</th><th>Prevent · Gleipnir SCP replay</th><th>Detect · Muninn</th></tr>
{''.join(rows)}</table>

<h2>Kill chains <small>⛔ guardrail that denies the step · 👁 detection that fires on it · “new” = not in v3.0</small></h2>
{''.join(chains)}

<h2>ATT&amp;CK technique coverage <small>steps blocked / detected per technique</small></h2>
<table><tr><th>Tactic</th><th>Technique</th><th>Uses</th><th>Blocked</th><th>Detected</th></tr>{''.join(tech)}</table>
{f'<h2>False positives</h2><ul>{fps}</ul>' if fps else '<p class="note">0 false positives: no alert touched a benign record (pipeline re-applies, the app, the scanner, engineers on the VPN).</p>'}

<h2>How it is scored</h2>
<p class="dim"><b>Predict</b>: Frigg's attack-path analysis of the live account (taken after the weaknesses are planted, before any attack)
has a critical/high path from the scenario's foothold to its objective (“exposure”: the foothold can reach it directly, no escalation).
<b>Prevent</b>: every attack record is replayed through the SCPs; the scenario counts as prevented if a step at or before the objective is denied.
<b>Detect</b>: Muninn runs over the whole trail; an alert counts for every step whose records it contains.
<b>Precision</b>: an alert with no attack record is a false positive, and every benign call must still be allowed.
CI fails if any scenario the v3.0 controls caught stops being caught, or if precision drops.</p>
<footer>Bifröst · <code>bifrost ragnarok</code> · <a style="color:var(--accent)" href="ragnarok.json">raw JSON</a> ·
<a style="color:var(--accent)" href="ragnarok.md">Markdown</a></footer>
</main></body></html>"""

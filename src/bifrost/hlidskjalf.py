"""Hliðskjálf: Odin's high seat, from which he can see all nine realms.

Writes two things at the end of the saga:
  - postmortem.md   a blameless post-incident review, told by the three Norns:
                    Urðr (what happened), Verðandi (what we did), Skuld (what we will change)
  - index.html      a single-file dashboard of the whole run
"""

from __future__ import annotations

from html import escape

from . import muninn

SEV_CLASS = {"critical": "crit", "high": "high", "medium": "med", "low": "low"}

ACTS = [
    ("1", "Heimdall", "Gate", "Protect", "Terraform plans scanned before deploy"),
    ("2", "Bifröst", "Deploy", "Protect", "terraform apply builds Asgard"),
    ("3", "Freyr", "Workload", "Identify", "the app writes customer data"),
    ("4", "Huginn", "Posture", "Identify", "live scan + drift vs Terraform"),
    ("5", "Loki", "Attack", "Red team", "a leaked key becomes an account takeover"),
    ("6", "Muninn", "Detect", "Detect", "CloudTrail detections → one incident"),
    ("7", "Thor", "Respond", "Respond", "contain, repair, verify, eradicate"),
    ("8", "Mimir", "Recover", "Recover", "restore from S3 versions, verify hashes"),
    ("9", "Huginn", "Verify", "Identify", "no drift, posture back to 100"),
    ("10", "Norns", "Learn", "Govern", "blameless postmortem"),
]


def _t(iso: str) -> str:
    return iso[11:23] if iso and len(iso) > 19 else iso


def _dur(seconds: float) -> str:
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.2f} s"


# --------------------------------------------------------------------------
# Postmortem
# --------------------------------------------------------------------------

def postmortem(summary, inc, attack, response, rec, before, after) -> str:
    d = summary["detect"]
    by_tech = {a["technique"]: a for a in inc["alerts"]}
    lines = [
        f"# Post-incident review · {inc['id']} · {inc['title']}",
        "",
        "_Blameless format: we look at how the system allowed this, not who to blame._",
        "",
        "## Summary",
        "",
        f"An access key belonging to **hodr** (an engineer's IAM user created by hand, outside Terraform) leaked "
        f"in a public dotfiles repository. An attacker used it from `{attack['attacker_ip']}` to escalate to admin through "
        f"an over-broad `iam:PutUserPolicy` permission, stop CloudTrail, create a backdoor user, download "
        f"{len(attack['objects_touched'])} customer records, overwrite them with ciphertext, and schedule the KMS key "
        f"for deletion.",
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
        "",
        "_The emulator runs at machine speed; in a real account the same pipeline works in seconds to minutes, "
        "bounded by CloudTrail delivery (~5 min) or EventBridge (near real time)._",
        "",
        "## Urðr · what happened (timeline, UTC)",
        "",
        "| Time | ATT&CK | Tactic | Attacker action | Detected by |",
        "|---|---|---|---|---|",
    ]
    for s in attack["steps"]:
        a = by_tech.get(s["technique"])
        det = f"{a['detection']} {a['title']}" if a else "—"
        lines.append(f"| {_t(s['at'])} | {s['technique']} | {s['tactic']} | {s['what']} | {det} |")
    lines += ["", "## Verðandi · what we did (response)", "", "| Phase | Action | Target | Result |", "|---|---|---|---|"]
    for a in response["actions"]:
        lines.append(f"| {a['phase']} | {a['action']} | `{a['target']}` | {a['result']} |")
    lines += [
        "",
        f"Evidence: `{response['evidence']['records']}` CloudTrail records, SHA-256 `{response['evidence']['sha256']}`.",
        "",
        "## Root cause (five whys)",
        "",
        "1. **Why could the attacker get admin?** hodr's user had `iam:PutUserPolicy` on `*`, so it could write itself any policy.",
        "2. **Why did it have that?** It was added by hand two years ago to avoid waiting on permission tickets.",
        "3. **Why wasn't it caught?** It was never in Terraform, so Heimdall never saw it. Huginn *did* flag it "
        "(TYR-IAM-02 and unmanaged drift) but the finding sat in a backlog.",
        "4. **Why was a long-lived key usable from the internet?** Static IAM user keys work from anywhere; "
        "nothing tied them to the corporate network or to MFA.",
        "5. **Why did the data survive?** Versioning on the vault (a Tyr law), and Thor cancelled the KMS key deletion "
        "inside the waiting period.",
        "",
        "## Skuld · what we will change (action items)",
        "",
        "| # | Action | Type | Control |",
        "|---|---|---|---|",
        "| 1 | Move humans to IAM Identity Center (SSO, MFA, short-lived credentials); no IAM users for people | Prevent | — |",
        "| 2 | Import every hand-made resource into Terraform or delete it; Huginn drift findings get a 7-day SLA | Prevent | — |",
        "| 3 | SCP: deny `cloudtrail:StopLogging`, `kms:ScheduleKeyDeletion` and `iam:CreateUser` outside the pipeline role | Prevent | CloudTrail.1, KMS.3 |",
        "| 4 | Enable S3 Object Lock (governance mode) on the vault so versions can't be deleted either | Recover | S3.15 |",
        "| 5 | Secret scanning + push protection on every repo; auto-quarantine any key AWS reports as exposed | Detect | — |",
        "| 6 | Condition hodr-style keys on `aws:SourceIp` / `aws:ViaAWSService` where static keys must remain | Protect | — |",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------

CSS = """
:root{--bg:#0b1020;--panel:#121a2e;--panel2:#18223b;--ink:#e6ebf5;--dim:#93a0b8;--line:#25314d;
--accent:#7dd3fc;--gold:#f5c76b;--ok:#4ade80;--crit:#f472b6;--high:#f87171;--med:#fbbf24;--low:#60a5fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:28px;margin:0}h2{font-size:19px;margin:34px 0 12px;display:flex;gap:10px;align-items:baseline}
h2 small{color:var(--dim);font-weight:400;font-size:14px}
.sub{color:var(--dim);margin:4px 0 22px}.rune{color:var(--gold)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.kpi b{display:block;font-size:24px;margin:2px 0}.kpi span{color:var(--dim);font-size:13px}
.kpi.good b{color:var(--ok)}.kpi.bad b{color:var(--high)}
.acts{display:grid;grid-template-columns:repeat(10,1fr);gap:6px;margin-top:22px}
.act{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px;font-size:12px;min-height:92px}
.act i{font-style:normal;color:var(--gold);font-weight:700}.act b{display:block;font-size:13px}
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
.matrix{display:grid;grid-template-columns:repeat(7,1fr);gap:8px}
.tac{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px}
.tac h4{margin:0 0 8px;font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.04em}
.tech{background:#3b1530;border:1px solid #6b2152;border-radius:8px;padding:6px 8px;font-size:12px;margin-bottom:6px}
.tech b{color:var(--crit)}.tech span{display:block;color:var(--ink)}
.note{background:var(--panel);border-left:3px solid var(--gold);padding:10px 14px;border-radius:8px;color:var(--dim);margin-top:12px}
footer{margin-top:40px;color:var(--dim);font-size:13px}
@media(max-width:900px){.acts{grid-template-columns:repeat(5,1fr)}.two{grid-template-columns:1fr}.matrix{grid-template-columns:repeat(2,1fr)}}
"""


def _sev(s: str) -> str:
    return f'<span class="sev {SEV_CLASS.get(s, "low")}">{escape(s)}</span>'


def _findings_table(findings: list[dict], with_where: bool = True) -> str:
    if not findings:
        return '<p class="okc">No findings.</p>'
    head = "<tr><th>Severity</th><th>Law</th><th>Resource</th><th>Finding</th>" + ("<th>Where</th>" if with_where else "") + "</tr>"
    rows = []
    for f in findings:
        where = f"<td><code>{escape(f['file'])}:{f['line']}</code></td>" if with_where and f.get("file") else ("<td></td>" if with_where else "")
        rows.append(f"<tr><td>{_sev(f['severity'])}</td><td><code>{escape(f['law'])}</code><br><span class='dim'>{escape(f['control'])}</span></td>"
                    f"<td><code>{escape(f['resource'])}</code></td><td>{escape(f['message'])}</td>{where}</tr>")
    return f"<table>{head}{''.join(rows)}</table>"


def render(summary, gate, pr_gate, before, after, attack, watch, inc, response, rec) -> str:
    d = summary["detect"]
    by_tech = {a["technique"]: a for a in inc["alerts"]}
    kpis = [
        ("bad", "BLOCKED", f"Loki's PR · {summary['gate']['loki_pr']['blocking']} blocking findings"),
        ("good", f"{summary['posture_before']['score']} → {summary['posture_after']['score']}", "live posture score"),
        ("bad", f"{d['alerts']} alerts", f"→ 1 incident · {len(d['techniques'])} ATT&CK techniques"),
        ("good", _dur(response["time_to_contain_seconds"]), "to contain · attacker keys denied"),
        ("good", f"{rec['verified']}/{rec['objects']}", f"restored &amp; SHA-256 verified · RPO {rec['rpo_objects_lost']}"),
        ("good", "0 drift", "terraform plan exit code 0"),
    ]
    kpi_html = "".join(f'<div class="kpi {c}"><b>{v}</b><span>{t}</span></div>' for c, v, t in kpis)
    acts_html = "".join(
        f'<div class="act{" loki" if god == "Loki" else ""}"><i>Act {n}</i><b>{god}</b><em>{csf}</em><br>{escape(what)}</div>'
        for n, god, _verb, csf, what in ACTS)

    timeline = []
    for s in attack["steps"]:
        a = by_tech.get(s["technique"])
        det = f"{_sev(a['severity'])} <code>{a['detection']}</code> {escape(a['title'])}" if a else '<span class="badc">missed</span>'
        timeline.append(f"<tr><td><code>{_t(s['at'])}</code></td><td><code>{s['technique']}</code><br><span class='dim'>{s['tactic']}</span></td>"
                        f"<td>{escape(s['what'])}</td><td>{det}</td></tr>")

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
        f"<tr><td><code>{r['user']}</code></td><td><code>{r['access_key']}</code></td><td>{r['call']}</td>"
        f"<td class='{'okc' if r['result'] != 'ok' else 'badc'}'>{r['result']}</td></tr>" for r in response["replay"])

    drift_rows = "".join(f"<tr><td>{_sev(x['severity'])}</td><td><code>{escape(x['resource'])}</code></td><td>{escape(x['change'])}</td></tr>"
                         for x in before["drift"]) or "<tr><td colspan=3 class='okc'>No drift.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hliðskjálf · Bifröst saga</title><style>{CSS}</style></head><body><main>
<h1><span class="rune">ᛒ</span> Hliðskjálf <span class="dim" style="font-weight:400">· the Bifröst saga</span></h1>
<p class="sub">One run of <code>bifrost saga</code>: Terraform gate → deploy → posture → attack → detect → respond → recover → verify.
Local AWS emulator, IAM enforced, every API call audited. Run {escape(summary['started'][:19].replace('T', ' '))} UTC ·
{summary['duration_seconds']} s · {summary['trail_events']} audited API calls.</p>
<div class="kpis">{kpi_html}</div>
<div class="acts">{acts_html}</div>

<h2>Act 1 · Heimdall blocks Loki's pull request <small>policy as code on the Terraform plan · SARIF → GitHub code scanning</small></h2>
<p class="dim"><code>terraform/asgard</code>: <span class="okc">PASSED</span> ({gate['score']}/100, 0 findings).
<code>+ terraform/loki-pr</code>: <span class="badc">BLOCKED</span> ({pr_gate['score']}/100), "quick partner share + CI access (urgent, pls approve)":</p>
{_findings_table(pr_gate['findings'])}

<h2>Act 4 · Huginn's first flight <small>live posture + drift, before the attack · score {before['score']}/100</small></h2>
<div class="two"><div>{_findings_table(before['findings'], False)}</div>
<div><table><tr><th>Severity</th><th>Resource</th><th>Drift from Terraform</th></tr>{drift_rows}</table></div></div>
<p class="note">The warning was there: Höðr's hand-made user could rewrite its own permissions. The fix ticket was still in the backlog.</p>

<h2>Acts 5–6 · Loki attacks, Muninn remembers <small>{d['events']} CloudTrail records → {d['alerts']} alerts → 1 incident ({escape(inc['id'])})</small></h2>
<table><tr><th>Time (UTC)</th><th>ATT&amp;CK</th><th>Loki did</th><th>Muninn detected</th></tr>{''.join(timeline)}</table>
<h2>MITRE ATT&amp;CK coverage <small>techniques seen in {escape(inc['id'])}, by tactic</small></h2>
<div class="matrix">{matrix}</div>

<h2>Act 7 · Thor's playbook <small>NIST 800-61: preserve → contain → repair → verify → eradicate</small></h2>
<table><tr><th>Phase</th><th>Action</th><th>Target</th><th>Result</th><th>t+</th></tr>{thor_rows}</table>
<h2>Proof of containment <small>Loki retries every key he has</small></h2>
<table><tr><th>Identity</th><th>Access key</th><th>Call</th><th>Result</th></tr>{replay_rows}</table>

<h2>Act 8 · Mimir restores the vault <small>S3 versioning · SHA-256 ledger</small></h2>
<div class="kpis"><div class="kpi good"><b>{len(rec['restored'])}</b><span>objects restored from older versions</span></div>
<div class="kpi good"><b>{rec['verified']}/{rec['objects']}</b><span>SHA-256 match the ledger</span></div>
<div class="kpi good"><b>{rec['rpo_objects_lost']}</b><span>objects lost (RPO)</span></div>
<div class="kpi good"><b>{rec['rto_ms']} ms</b><span>recovery time (RTO)</span></div>
<div class="kpi"><b>{len(rec['removed'])}</b><span>ransom note removed (kept as a version for evidence)</span></div></div>

<h2>Act 9 · Huginn's second flight <small>terraform plan -detailed-exitcode = {summary['posture_after']['terraform_exit_code']}</small></h2>
<p>Live posture <span class="okc">{after['score']}/100</span>, {len(after['findings'])} findings, {len(after['drift'])} drift. Asgard matches its code again.</p>

<footer>Bifröst · Terraform · AWS (moto emulator) · Python · GitHub Actions · reports in <code>runtime/reports/</code>
(postmortem.md, SARIF, JSON) · <a style="color:var(--accent)" href="https://github.com/danielguillaumont/bifrost">source</a></footer>
</main></body></html>
"""

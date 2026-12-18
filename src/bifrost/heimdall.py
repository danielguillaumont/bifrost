"""Heimdall: guardian of the Bifröst bridge. Nothing reaches Asgard unseen.

The shift-left gate. Runs Tyr's laws on a Terraform plan (before anything is
deployed), asks Frigg whether the plan opens an attack path (a chain of
individually harmless permissions that ends at admin or the crown jewels), and:
  - writes SARIF so GitHub shows each finding as an annotation on the PR diff
  - writes a Markdown summary for the GitHub Actions job page
  - fails the pipeline when a finding is at or above the blocking severity
"""

from __future__ import annotations

import re
from pathlib import Path

from . import __version__, frigg, gjallarhorn, leaks, tyr
from .model import from_plan

_RESOURCE = re.compile(r'^[ \t]*resource\s+"([^"]+)"\s+"([^"]+)"', re.M)
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}


def locate(sources: list[tuple[Path, str]]) -> dict[str, tuple[str, int]]:
    """Map terraform addresses to (repo-relative file, line) for PR annotations."""
    where = {}
    for folder, rel in sources:
        for tf in sorted(Path(folder).glob("*.tf")):
            text = tf.read_text(encoding="utf-8")
            for m in _RESOURCE.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                where[f"{m.group(1)}.{m.group(2)}"] = (f"{rel}/{tf.name}", line)
    return where


PATH_RULE = tyr.Law(
    id="FRIGG-01", title="No attack path to admin or the crown jewels", severity="critical", kinds=(),
    control="—", csf="Protect",
    why="Each permission looks fine alone; chained together they let an outsider or a low-privilege identity take over.",
    fix="Remove the permission named in the path (the choke point), pin the trust policy, or add a permissions boundary.")


def scan_plan(plan: dict, sources: list[tuple[Path, str]] | None = None) -> dict:
    resources = from_plan(plan)
    report = tyr.evaluate(resources, live=False)
    paths = frigg.analyze(resources)
    report["attack_paths"] = paths
    by_name = {(r.name): r for r in resources if r.kind in ("iam_user", "iam_role")}
    for p in paths["findings"]:
        r = by_name.get(p["start"])
        report["findings"].append({
            "law": PATH_RULE.id, "title": PATH_RULE.title, "severity": p["severity"], "control": PATH_RULE.control,
            "csf": PATH_RULE.csf, "resource": r.label if r else p["start"], "address": r.address if r else p["start"],
            "message": f"attack path: {p['entry']} → {p['summary']}", "fix": PATH_RULE.fix, "source": "plan",
        })
        report["counts"][p["severity"]] = report["counts"].get(p["severity"], 0) + 1
    where = locate(sources or [])
    for f in report["findings"]:
        base = f["address"].split("[", 1)[0]
        f["file"], f["line"] = where.get(base, (None, None))
    report["blocking"] = [f for f in report["findings"] if f["severity"] in ("critical", "high")]
    return report


def refused(result: dict) -> dict:
    """The report for a change Gjallarhorn wouldn't plan: same shape as a real one, score 0, nothing executed."""
    report = tyr.evaluate([], live=False)
    report["attack_paths"] = frigg.analyze([])
    report["findings"] = gjallarhorn.findings(result)
    for f in report["findings"]:
        report["counts"][f["severity"]] += 1
    report["score"] = 0
    report["refused"] = True
    report["gjallarhorn"] = result
    report["blocking"] = [f for f in report["findings"] if f["severity"] in ("critical", "high")]
    return report


def add_warnings(report: dict, result: dict) -> dict:
    """A change that was planned can still carry Gjallarhorn's non-blocking findings (provisioners, unpinned modules)."""
    report["gjallarhorn"] = result
    for f in gjallarhorn.findings(result):
        report["findings"].append(f)
        report["counts"][f["severity"]] += 1
    return report


_MD_ESCAPE = str.maketrans({"|": "\\|", "<": "&lt;", ">": "&gt;", "[": "\\[", "]": "\\]", "*": "\\*", "_": "\\_",
                            "\n": " ", "\r": " "})


def md(value) -> str:
    """Plan values are attacker-controlled: they must not break the table, fake a verdict, inject a link or
    HTML, or @mention anyone. Prose is escaped; see code() for values shown as code."""
    # redact first: escaping turns ghs_… into ghs\_… and the redactor would no longer see the token
    text = leaks.scrub(str(value))[0]
    return text.translate(_MD_ESCAPE).replace("@", "@\u2060").replace("#", "#\u2060")


def code(value) -> str:
    """A value shown as `code`: backticks can't close the span early, pipes can't split the table row."""
    text = leaks.scrub(str(value))[0].replace("`", "ʼ").replace("|", "¦").replace("\n", " ").replace("\r", " ")
    return f"`{text}`"


def passed(report: dict, fail_on: str = "high") -> bool:
    limit = tyr.SEVERITY_ORDER.index(fail_on)
    return not any(tyr.SEVERITY_ORDER.index(f["severity"]) <= limit for f in report["findings"])


def to_sarif(report: dict) -> dict:
    rules = []
    for lw in [*tyr.LAWS, PATH_RULE, *gjallarhorn.LAWS.values()]:
        rules.append({
            "id": lw.id,
            "name": lw.title,
            "shortDescription": {"text": lw.title},
            "fullDescription": {"text": lw.why},
            "help": {"text": f"{lw.why}\nFix: {lw.fix}",
                     "markdown": f"**Why:** {lw.why}\n\n**Fix:** {lw.fix}\n\n**AWS Security Hub control:** {lw.control} · **NIST CSF:** {lw.csf}"},
            "defaultConfiguration": {"level": SARIF_LEVEL[lw.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[lw.severity],
                           "tags": ["security", "terraform", "aws", lw.csf.lower()]},
        })
    results = []
    for f in report["findings"]:
        result = {
            "ruleId": f["law"],
            "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['resource']}: {f['message']}. Fix: {f['fix']}"},
            "partialFingerprints": {"bifrost/v1": f"{f['law']}:{f['address']}:{f['message']}"},
        }
        if f.get("file"):
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"], "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": f["line"]},
            }}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Heimdall",
                "informationUri": "https://github.com/danielguillaumont/bifrost",
                "semanticVersion": __version__,
                "rules": rules,
            }},
            "results": results,
        }],
    }


def to_markdown(report: dict, title: str = "Heimdall · Terraform security gate", fail_on: str = "high") -> str:
    ok = passed(report, fail_on)
    c = report["counts"]
    verdict = ("PASSED: the bridge is open" if ok else
               "REFUSED: Gjallarhorn would not let this code be planned" if report.get("refused") else
               "BLOCKED: Heimdall closed the bridge")
    lines = [
        f"## {'✅' if ok else '⛔'} {title}",
        "",
        f"**{verdict}** · "
        f"posture score **{report['score']}/100** · {report['resources']} resources checked · "
        f"blocking at **{fail_on}** and above",
        "",
        f"| critical | high | medium | low |\n|---|---|---|---|\n| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |",
    ]
    if report["findings"]:
        lines += ["", "| Severity | Law | Resource | Finding | Where |", "|---|---|---|---|---|"]
        for f in report["findings"]:
            where = code(f"{f['file']}:{f['line']}") if f.get("file") else ""
            lines.append(f"| {f['severity']} | {f['law']} ({f['control']}) | {code(f['address'])} | {md(f['message'])} | {where} |")
    if report["not_evaluable"]:
        lines += ["", f"_{len(report['not_evaluable'])} check(s) could not be evaluated at plan time (values known only after apply)._"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Pull-request view: what THIS change adds, compared with the base branch
# --------------------------------------------------------------------------
COMMENT_MARKER = "<!-- bifrost-heimdall -->"


def _key(f: dict) -> tuple:
    return f["law"], f["address"], f["message"]


def diff(base: dict, head: dict) -> dict:
    """Findings and attack paths the head adds or removes relative to the base."""
    known, now = {_key(f) for f in base["findings"]}, {_key(f) for f in head["findings"]}
    return {
        "new_findings": [f for f in head["findings"] if _key(f) not in known],
        "fixed_findings": [f for f in base["findings"] if _key(f) not in now],
        "new_paths": frigg.new_paths(base["attack_paths"], head["attack_paths"]),
        "closed_paths": frigg.new_paths(head["attack_paths"], base["attack_paths"]),
    }


def _chain(p: dict) -> str:
    hops = " → ".join(f"{code(h['to'])} ({md(h['via'])})" for h in p["hops"])
    sink = "**ADMIN**" if p["sink"] == "admin" else f"**{md(p['sink_title'])}**"
    return f"**{md(p['entry'])}** → {code(p['start'])}" + (f" → {hops}" if hops else "") + f" → {sink}"


_MERMAID_SAFE = re.compile(r"[^A-Za-z0-9 _.:/+=,()-]")


def _label(value, limit: int = 60) -> str:
    """A Mermaid label from attacker-controlled text: secrets redacted, then only plain characters kept, so it
    can't close the quote, start a statement (click, style), close the code fence, or carry markup or an @."""
    text = _MERMAID_SAFE.sub(" ", leaks.scrub(str(value))[0])
    text = re.sub(r"\s+", " ", text).strip()
    return (text[:limit - 1] + "…") if len(text) > limit else (text or "?")


def mermaid(paths: list[dict], limit: int = 6) -> str:
    """The new attack paths as one diagram (GitHub renders ```mermaid blocks): entry → identities → objective."""
    ids: dict[str, str] = {}
    lines = ["```mermaid", "flowchart LR"]
    edges: set[tuple[str, str, str]] = set()
    sinks = set()

    def node(name: str) -> str:
        if name not in ids:
            ids[name] = f"n{len(ids)}"
            lines.append(f'  {ids[name]}["{_label(name)}"]')
        return ids[name]

    for p in paths[:limit]:
        entry = node(p["entry"])
        prev = node(p["start"])
        if (entry, prev, "") not in edges:
            edges.add((entry, prev, ""))
        for h in p["hops"]:
            nxt = node(h["to"])
            edges.add((prev, nxt, _label(h["via"], 40)))
            prev = nxt
        sink = node("ADMIN" if p["sink"] == "admin" else p["sink_title"])
        sinks.add(sink)
        if prev != sink:
            edges.add((prev, sink, ""))
    for a, b, via in sorted(edges):
        lines.append(f'  {a} -->|"{via}"| {b}' if via else f"  {a} --> {b}")
    lines += ["  classDef sink fill:#4a1520,stroke:#e5534b,color:#fff",
              f"  class {','.join(sorted(sinks))} sink", "```"]
    return "\n".join(lines)


def to_comment(head: dict, delta: dict | None, fail_on: str = "high") -> str:
    """A sticky PR comment: the verdict, then only what this pull request changes."""
    ok = passed(head, fail_on)
    blocking = [f for f in (delta["new_findings"] if delta else head["findings"])
                if tyr.SEVERITY_ORDER.index(f["severity"]) <= tyr.SEVERITY_ORDER.index(fail_on)]
    verdict = ("refused to plan this change" if head.get("refused") else
               "no new risk" if ok and not blocking else "this change opens risk")
    lines = [COMMENT_MARKER, f"### {'✅' if ok and not blocking else '⛔'} Heimdall: {verdict}", ""]
    if head.get("refused"):
        lines += ["**Gjallarhorn** found Terraform that would run a program, call out, or read files outside its folder "
                  "during `terraform plan`. Nothing was planned or executed. A maintainer can review the lines below.", ""]
    lines += [f"Posture score **{head['score']}/100** · {head['resources']} resources · blocking at **{fail_on}**+"]
    if delta is not None:
        lines[-1] += (f" · **{len(delta['new_findings'])}** new finding(s), {len(delta['fixed_findings'])} fixed · "
                      f"**{len(delta['new_paths'])}** new attack path(s), {len(delta['closed_paths'])} closed")
    if delta and delta["new_paths"]:
        lines += ["", "#### New attack paths", "Frigg walked the IAM graph of the planned account. This change adds:", ""]
        lines += [f"- {p['severity'].upper()} {_chain(p)}" for p in delta["new_paths"]]
        lines += ["", mermaid(delta["new_paths"])]
    shown = delta["new_findings"] if delta else head["findings"]
    if shown:
        lines += ["", "#### " + ("New findings" if delta else "Findings"), "",
                  "| Severity | Rule | Resource | Finding | Where |", "|---|---|---|---|---|"]
        for f in shown:
            where = code(f"{f['file']}:{f['line']}") if f.get("file") else ""
            lines.append(f"| {f['severity']} | {f['law']} | {code(f['address'])} | {md(f['message'])} | {where} |")
    if delta and delta["fixed_findings"]:
        lines += ["", f"<details><summary>{len(delta['fixed_findings'])} finding(s) fixed by this change</summary>", ""]
        lines += [f"- ~~{f['law']} {code(f['address'])}: {md(f['message'])}~~" for f in delta["fixed_findings"]]
        lines += ["", "</details>"]
    lines += ["", "<sub>Bifröst Heimdall: Terraform plan → policy-as-code laws + IAM attack-path analysis, "
              "run in a local AWS emulator (no cloud credentials).</sub>"]
    return "\n".join(lines) + "\n"

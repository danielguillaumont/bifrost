"""Heimdall's hearing: he can hear grass grow and wool grow on sheep. Secret scanning.

Finds credentials committed to files: the way Höðr's key leaks in the saga, and
the way Loki finds it (attackers run the same scanners on public GitHub within
minutes of a push). Two kinds of rule, like gitleaks / trufflehog / GitHub
secret scanning:

  - token patterns with a known shape (an AWS access key id is AKIA or ASIA plus
    16 base-32 characters; GitHub tokens start ghp_ / github_pat_ ...)
  - a generic rule for "secret-looking name = high-entropy value", scored with
    Shannon entropy so that "password = changeme" isn't flagged but a random
    40-character key is

Findings are reported redacted (first 4 characters only) and as SARIF, so CI
can upload them to GitHub code scanning. Allow a known false positive with a
`bifrost:allow-secret` comment on the same line.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".terraform", "runtime", "_site", ".pytest_cache",
             ".ruff_cache", "dist", "build"}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".whl", ".exe", ".dll", ".lock",
                 ".pyc"}
ALLOW_MARK = "bifrost:allow-secret"
DOC_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}  # AWS's documentation keys


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    pattern: re.Pattern
    group: int = 0
    min_entropy: float = 0.0


RULES = [
    Rule("LEAK-AWS-01", "AWS access key id", "critical",
         re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[A-Z2-7]{16})\b"), 1),
    Rule("LEAK-AWS-02", "AWS secret access key", "critical",
         re.compile(r"(?i)aws_?secret_?access_?key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), 1, 3.5),
    Rule("LEAK-GH-01", "GitHub token", "critical",
         re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"), 1),
    Rule("LEAK-AUTH-01", "HTTP authorization header", "critical",
         re.compile(r"(?i)\bauthorization:\s*(?:basic|bearer|token)\s+([A-Za-z0-9+/=._~-]{20,})"), 1),
    Rule("LEAK-JWT-01", "JSON web token", "high",
         re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), 1),
    Rule("LEAK-KEY-01", "Private key", "critical",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----")),
    Rule("LEAK-SLACK-01", "Slack token", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b"), 1),
    Rule("LEAK-GEN-01", "High-entropy secret assignment", "high",
         re.compile(r"(?i)(?<!arn:aws:)(?<!arn:aws-cn:)(?<!arn:aws-us-gov:)(?<!\d{12}:)\b[\w.-]*(?:secret|passw(?:or)?d|token|api_?key|private_?key)[\w.-]*\s*[=:]\s*[\"']?(?!arn:aws)([^\s\"'#&,;]{16,})"),
         1, 4.0),  # an ARN (arn:aws:secretsmanager:…:secret:name) is a secret's address, not the secret
]


@dataclass
class Leak:
    rule: str
    title: str
    severity: str
    file: str
    line: int
    preview: str        # redacted
    entropy: float

    def to_dict(self) -> dict:
        return asdict(self)


def entropy(s: str) -> float:
    """Shannon entropy in bits per character (random base64 ≈ 5–6, English ≈ 3–4)."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def redact(secret: str) -> str:
    return secret[:4] + "…" + f"({len(secret)} chars)"


def scan_text(text: str, file: str = "<text>") -> list[Leak]:
    found: list[Leak] = []
    for n, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARK in line:
            continue
        taken: list[tuple[int, int]] = []  # one secret, one finding: the most specific rule wins (rules are ordered)
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                start, end = m.span(rule.group)
                if any(start < b and a < end for a, b in taken):
                    continue
                secret = m.group(rule.group)
                if secret in DOC_EXAMPLES or "EXAMPLE" in secret:
                    continue
                h = entropy(secret)
                if h < rule.min_entropy:
                    continue
                taken.append((start, end))
                found.append(Leak(rule.id, rule.title, rule.severity, file, n, redact(secret), round(h, 2)))
    return found


def scrub(text: str) -> tuple[str, int]:
    """Redact every secret in text that is about to leave the runner (a PR comment, SARIF, a log line).

    Unlike scan_text, nothing opts out here: the text can be attacker-controlled, so an allow-comment
    or the word EXAMPLE must not switch the filter off."""
    out, n = [], 0
    for line in text.split("\n"):
        spans: list[tuple[int, int, str]] = []
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                start, end = m.span(rule.group)
                if any(start < b and a < end for a, b, _ in spans) or m.group(rule.group) in DOC_EXAMPLES:
                    continue
                if entropy(m.group(rule.group)) < rule.min_entropy:
                    continue
                spans.append((start, end, rule.id))
        for start, end, rule_id in sorted(spans, reverse=True):
            # nothing of the value leaves, not even the short prefix the local scan results show
            line = line[:start] + f"[REDACTED:{rule_id}]" + line[end:]
        n += len(spans)
        out.append(line)
    return "\n".join(out), n


def secrets_in(text: str) -> list[str]:
    """The raw secrets (unredacted): what an attacker's scraper keeps."""
    out = []
    for line in text.splitlines():
        for rule in RULES[:2]:
            for m in rule.pattern.finditer(line):
                if "EXAMPLE" not in m.group(rule.group):
                    out.append(m.group(rule.group))
    return out


def files(root: Path):
    for p in sorted(root.rglob("*")):
        if p.is_dir() or p.suffix.lower() in SKIP_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        yield p


def scan(root: Path) -> dict:
    root = Path(root)
    leaks: list[Leak] = []
    count = 0
    for p in files(root):
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        count += 1
        leaks += scan_text(text, p.relative_to(root).as_posix())
    return {"files": count, "leaks": [x.to_dict() for x in leaks], "rules": len(RULES)}


def to_sarif(report: dict) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Heimdall secrets",
                "informationUri": "https://github.com/danielguillaumont/bifrost",
                "rules": [{"id": r.id, "name": r.title, "shortDescription": {"text": r.title},
                           "defaultConfiguration": {"level": level[r.severity]},
                           "properties": {"security-severity": "9.0" if r.severity == "critical" else "7.0",
                                          "tags": ["security", "secrets"]}} for r in RULES],
            }},
            "results": [{
                "ruleId": x["rule"], "level": level[x["severity"]],
                "message": {"text": f"{x['title']} committed in {x['file']} ({x['preview']}). Rotate it, then remove it."},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": x["file"], "uriBaseId": "%SRCROOT%"},
                                                    "region": {"startLine": x["line"]}}}],
                "partialFingerprints": {"bifrost/v1": f"{x['rule']}:{x['file']}:{x['preview']}"},
            } for x in report["leaks"]],
        }],
    }

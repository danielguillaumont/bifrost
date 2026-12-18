"""Gjallarhorn: Heimdall's horn. It sounds before hostile code reaches the bridge.

`terraform plan` is not read-only. Providers are programs downloaded at init,
`data "external"` runs any command, `data "http"` calls any URL, and `file()`
reads any file the runner can (a checkout's token lives in `.git/config`, the
job's environment in `/proc/self/environ`). A pull request is untrusted input, so
before Heimdall plans one, Gjallarhorn reads every Terraform file it would load
and refuses to plan code that could run, call out or read outside its own folder.

The scan is deliberately simple and fails closed: it reads raw text (comments
included, so a comment can't hide a call), and anything it can't prove safe
(a computed file path, an unknown provider) blocks. Two more layers sit behind it:
Terraform's own CLI configuration only installs allow-listed providers, and the
plan runs with a scrubbed environment in a copy of the folder that holds no links.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import tyr

ALLOWED_PROVIDERS = ("hashicorp/aws", "hashicorp/random", "hashicorp/null", "hashicorp/tls", "hashicorp/time")
BUILTIN = {"terraform"}
REDIRECT_KEYS = ("endpoints", "http_proxy", "https_proxy", "shared_credentials_files", "shared_config_files",
                 "custom_ca_bundle", "ec2_metadata_service_endpoint", "web_identity_token_file")  # terraform_data and friends ship inside Terraform
REGISTRIES = ("registry.terraform.io/", "registry.opentofu.org/")

LAWS = {
    "GJ-01": tyr.Law(
        id="GJ-01", title="Only allow-listed providers", severity="critical", kinds=(), control="—", csf="Protect",
        why="A provider is a program that runs during plan. `external` runs commands, `http` calls any URL, "
            "`local` reads files, and an unknown provider can do anything.",
        fix="Use only the allow-listed providers, or have a maintainer add one with --allow-provider."),
    "GJ-02": tyr.Law(
        id="GJ-02", title="File reads stay inside the module", severity="critical", kinds=(), control="—", csf="Protect",
        why="file(), templatefile() and friends run during plan and can read the runner's token, environment or "
            "SSH keys. A path Gjallarhorn can't check (computed, absolute, or with ..) could point anywhere.",
        fix='Use a literal path inside the module, e.g. file("${path.module}/policy.json").'),
    "GJ-03": tyr.Law(
        id="GJ-03", title="Provider traffic can't be redirected", severity="critical", kinds=(), control="—",
        csf="Protect",
        why="Custom endpoints, proxies, CA bundles or credential files make the provider send requests, or read "
            "credentials, somewhere the gate doesn't control.",
        fix="Remove endpoints / proxy / credential-file settings from provider blocks; the gate sets its own."),
    "GJ-04": tyr.Law(
        id="GJ-04", title="No override files", severity="critical", kinds=(), control="—", csf="Protect",
        why="Override files merge over everything else, including the gate's own wiring to the emulator.",
        fix="Fold the override into the normal configuration."),
    "GJ-05": tyr.Law(
        id="GJ-05", title="Provisioners need a reviewer", severity="medium", kinds=(), control="—", csf="Protect",
        why="local-exec, remote-exec and file provisioners run commands or copy files on apply. The gate never "
            "applies, but whoever does will run them.",
        fix="Prefer a resource or a pipeline step; if it must stay, make sure a reviewer reads the command."),
    "GJ-06": tyr.Law(
        id="GJ-06", title="Remote modules are pinned", severity="medium", kinds=(), control="—", csf="Identify",
        why="A module fetched from git or a URL without a pinned commit can change under you, like a moved tag.",
        fix="Pin git sources with ?ref=<full commit SHA> and registry modules with an exact version."),
    "GJ-07": tyr.Law(
        id="GJ-07", title="No links in Terraform folders", severity="critical", kinds=(), control="—", csf="Protect",
        why="A symlink named policy.json can point at .git/config; a safe-looking file() call then reads the token.",
        fix="Replace the link with the real file."),
    "GJ-08": tyr.Law(
        id="GJ-08", title="Local modules stay inside the repository", severity="critical", kinds=(), control="—",
        csf="Protect",
        why="The gate copies every local module a change calls so the plan can find it. A source like "
            "../../../../home/runner would copy, and hand to terraform, whatever lives there.",
        fix="Keep shared modules in the repository and call them by a relative path that stays inside it."),
}
BLOCKING = {law for law, lw in LAWS.items() if lw.severity == "critical"}

# Any run of whitespace and comments: HCL allows them between every pair of tokens
_WS = r"(?:\s+|/\*.*?\*/|(?:#|//)[^\n]*)*"
_Q = r'"([^"\n]*)"'
_I = r"([A-Za-z_][\w-]*)(?![\w-])"
# a label: quoted, or a bare identifier that is separated from the keyword before it
_LABEL = rf"(?:{_WS}{_Q}|(?:\s|/\*.*?\*/){_WS}{_I})"
_LABEL2 = rf'(?:{_WS}"[^"\n]*"|{_WS}[A-Za-z_][\w-]*(?![\w-]))'
# resource/data/ephemeral/action blocks always have two labels and then a body
_BLOCK = re.compile(rf'(?<![\w."-])(resource|data|ephemeral|action){_LABEL}{_LABEL2}{_WS}\{{', re.S)
_FILE_FUNCS = ("file", "filebase64", "fileexists", "fileset", "filemd5", "filesha1", "filesha256", "filesha512",
               "filebase64sha256", "filebase64sha512", "templatefile")
_FILE_CALL = re.compile(rf'(?<![\w.:-])({"|".join(_FILE_FUNCS)}){_WS}\(', re.S)
_PROVIDER_FN = re.compile(r"provider::([A-Za-z_][\w-]*)::")
_REQUIRED = re.compile(rf'([A-Za-z_][\w-]*){_WS}={_WS}\{{([^{{}}]*)\}}', re.S)
_REDIRECT = re.compile(rf'(?<![\w.-])(endpoints{_WS}\{{|endpoints{_WS}=|(?:http_proxy|https_proxy|shared_credentials_files|'
                       rf'shared_config_files|custom_ca_bundle|ec2_metadata_service_endpoint|web_identity_token_file){_WS}=)', re.S)
_PROVISIONER = re.compile(rf'(?<![\w.-])provisioner{_LABEL}{_WS}\{{', re.S)
_MODULE = re.compile(rf'(?<![\w.-])module{_LABEL}{_WS}\{{', re.S)
_SOURCE = re.compile(rf'source{_WS}={_WS}"([^"]*)"', re.S)
_VERSION = re.compile(rf'version{_WS}={_WS}"([^"]*)"', re.S)
_SAFE_PATH = re.compile(r"(?:\$\{path\.(?:module|root)\}(?:/[\w.-]+)*|[\w-][\w.-]*(?:/[\w.-]+)*)")
_SAFE_GLOB = re.compile(r"[\w.*?{},\[\]-]+(?:/[\w.*?{},\[\]-]+)*")
# file("${path.module}/DIR/${each.value}"): a computed path, safe only when each.value comes from fileset(DIR)
_EACH_PATH = re.compile(r'"\$\{path\.module\}/([\w.-]+(?:/[\w.-]+)*)/\$\{each\.(value|key)\}"')


@dataclass
class Hit:
    law: str
    file: str
    line: int
    message: str


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _safe_literal(arg: str, pattern: bool = False) -> bool:
    """A string literal whose path stays inside the module: no .., not absolute, nothing computed.
    pattern: a fileset() glob, relative to a base that is itself checked."""
    m = re.fullmatch(r'"([^"\\]*)"', arg.strip())
    if not m:
        return False
    path = m.group(1)
    if ".." in path.split("/") or path.startswith(("/", "~")) or re.match(r"[A-Za-z]:", path):
        return False
    return bool((_SAFE_GLOB if pattern else _SAFE_PATH).fullmatch(path))


def _fileset_bound(text: str, module_text: str, pos: int, folder: str, which: str) -> bool:
    """True when the block around pos iterates over fileset("${path.module}/<folder>", ...), so each.value
    (or each.key) can only be a file name inside that folder. Two shapes: the fileset in for_each itself,
    or a local built by a for loop over that fileset that passes the name through unchanged."""
    head = None
    for m in _BLOCK.finditer(text, 0, pos):
        head = m
    if head is None:
        return False
    fe = re.search(rf"(?<![\w.-])for_each{_WS}={_WS}([^\n]+)", text[head.start():pos], re.S)
    if not fe:
        return False
    expr = fe.group(1).strip()
    base = rf'fileset{_WS}\({_WS}"\$\{{path\.module\}}/{re.escape(folder)}"{_WS},{_WS}("[^"\n]*"){_WS}\)'
    direct = re.fullmatch(rf"(?:toset{_WS}\({_WS})?{base}(?:{_WS}\))?", expr, re.S)
    if direct:
        return _safe_literal(direct.group(1), pattern=True)
    local = re.fullmatch(r"local\.([A-Za-z_][\w-]*)", expr)
    if not local or which != "value":
        return False
    loop = re.search(rf"(?<![\w.-]){re.escape(local.group(1))}{_WS}={_WS}\{{{_WS}for{_WS}([A-Za-z_]\w*){_WS}in{_WS}"
                     rf"{base}{_WS}:{_WS}[^{{}}\n]*?=>{_WS}\1{_WS}\}}", module_text, re.S)
    return bool(loop) and _safe_literal(loop.group(2), pattern=True)


def _args(text: str, start: int) -> list[str]:
    """The top-level arguments of the call whose '(' is at start-1 (strings and nesting respected)."""
    args, depth, i, cur, quote = [], 0, start, [], False
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 1
            elif ch == '"':
                quote = False
        elif ch == '"':
            quote, cur = True, cur + [ch]
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            if depth == 0:
                args.append("".join(cur))
                return args
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    return [""]  # unterminated: unverifiable


def _body(text: str, start: int) -> str:
    """Text from start up to the brace that closes the block opened just before start."""
    depth, i, quote = 0, start, False
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = False
        elif ch == '"':
            quote = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            if depth == 0:
                return text[start:i]
            depth -= 1
        i += 1
    return text[start:]


def _source(src: str) -> str:
    src = src.lower()
    for reg in REGISTRIES:
        if src.startswith(reg):
            return src[len(reg):]
    return src  # another host stays qualified, so it never matches the allow-list


def _module_hits(rel: str, text: str) -> list[Hit]:
    hits = []
    for m in _MODULE.finditer(text):
        body = text[m.end():m.end() + 2000]
        src = _SOURCE.search(body)
        if not src:
            continue
        s, line = src.group(1), _line(text, m.start())
        if s.startswith(("./", "../")):
            continue
        if s.startswith(("git::", "github.com/", "bitbucket.org/", "git@")) or s.endswith(".git"):
            ref = re.search(r"[?&]ref=([0-9a-f]{40})\b", s)
            if not ref:
                hits.append(Hit("GJ-06", rel, line, f"module source {s!r} isn't pinned to a full commit SHA"))
        elif re.match(r"(https?|s3|gcs)::|https?://", s):
            hits.append(Hit("GJ-06", rel, line, f"module source {s!r} is fetched from a URL with no pin"))
        else:
            ver = _VERSION.search(body)
            if not ver or not re.fullmatch(r"=?\s*\d+\.\d+\.\d+", ver.group(1).strip()):
                hits.append(Hit("GJ-06", rel, line, f"registry module {s!r} has no exact version"))
    return hits


def _scan_hcl(rel: str, text: str, module_text: str = "", root: bool = True) -> tuple[list[Hit], dict[str, int], dict[str, str]]:
    """Hits, the provider local names used (name -> line), and required_providers sources (name -> source).
    module_text: every file of the same module (locals can live in another file). root: the folder the gate
    plans, whose AWS provider blocks get the gate's override (so their endpoints can't redirect anything)."""
    module_text = module_text or text
    hits: list[Hit] = []
    used: dict[str, int] = {}
    for m in _BLOCK.finditer(text):
        kind, typ = m.group(1), m.group(2) if m.group(2) is not None else m.group(3)
        line = _line(text, m.start())
        if kind == "data" and typ == "terraform_remote_state":
            hits.append(Hit("GJ-02", rel, line, "data \"terraform_remote_state\" reads another state, which can be any file"))
        used.setdefault(typ.split("_", 1)[0], line)
    for m in _PROVIDER_FN.finditer(text):
        used.setdefault(m.group(1), _line(text, m.start()))
    for m in _FILE_CALL.finditer(text):
        fn, line = m.group(1), _line(text, m.start())
        args = _args(text, m.end())
        checked = args[:2] if fn == "fileset" else args[:1]
        ok = bool(checked) and _safe_literal(checked[0]) and all(_safe_literal(a, pattern=True) for a in checked[1:])
        each = _EACH_PATH.fullmatch(checked[0].strip()) if checked and not ok and len(checked) == 1 else None
        if each and _fileset_bound(text, module_text, m.start(), each.group(1), each.group(2)):
            ok = True
        if not ok:
            shown = ", ".join(a.strip() for a in checked)[:80]
            hits.append(Hit("GJ-02", rel, line, f"{fn}({shown}) reads a path Gjallarhorn can't prove stays in the module"))
    for m in _REDIRECT.finditer(text):
        name = re.match(r"\w+", m.group(1)).group(0)
        if name == "endpoints" and root:
            continue  # the gate's override replaces the root module's endpoints blocks wholesale
        hits.append(Hit("GJ-03", rel, _line(text, m.start()), f"provider setting `{name}` redirects traffic or reads credentials"))
    for m in _PROVISIONER.finditer(text):
        kind = m.group(1) if m.group(1) is not None else m.group(2)
        hits.append(Hit("GJ-05", rel, _line(text, m.start()), f"provisioner \"{kind}\" runs on apply"))
    required = {}
    for block in re.finditer(rf"required_providers{_WS}\{{", text, re.S):
        for name, spec in _REQUIRED.findall(_body(text, block.end())):
            src = _SOURCE.search(spec)
            if src:
                required.setdefault(name, src.group(1))
    for m in re.finditer(rf'(?<![\w.-])provider{_LABEL}{_WS}\{{', text, re.S):
        name = m.group(1) if m.group(1) is not None else m.group(2)
        used.setdefault(name, _line(text, m.start()))
    hits += _module_hits(rel, text)
    return hits, used, required


def _walk_json(node, path=()):
    yield path, node
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk_json(v, (*path, k))
    elif isinstance(node, list):
        for v in node:
            yield from _walk_json(v, path)


def _scan_json(rel: str, text: str, module_text: str = "", root: bool = True) -> tuple[list[Hit], dict[str, int], dict[str, str]]:
    try:
        doc = json.loads(text)
    except ValueError:
        return [Hit("GJ-02", rel, 1, "a .tf.json file that isn't valid JSON can't be checked")], {}, {}
    # expressions in JSON live inside strings, so the HCL checks on the raw text still apply
    hits, used, required = _scan_hcl(rel, text, root=False)
    for path, node in _walk_json(doc):
        if len(path) == 2 and path[0] in ("resource", "data", "ephemeral", "action"):
            used.setdefault(str(path[1]).split("_", 1)[0], 1)
            if path[0] == "data" and path[1] == "terraform_remote_state":
                hits.append(Hit("GJ-02", rel, 1, "data \"terraform_remote_state\" reads another state, which can be any file"))
        if len(path) == 2 and path[0] == "provider":
            used.setdefault(str(path[1]), 1)
        if path[-1:] == ("required_providers",) and isinstance(node, dict):
            for name, spec in node.items():
                if isinstance(spec, dict) and "source" in spec:
                    required.setdefault(name, spec["source"])
        if len(path) >= 2 and path[0] == "provider" and isinstance(node, dict):
            for key in node:
                if key in REDIRECT_KEYS:
                    hits.append(Hit("GJ-03", rel, 1, f"provider setting `{key}` redirects traffic or reads credentials"))
        if path[-1:] == ("provisioner",) and isinstance(node, (dict, list)):
            hits.append(Hit("GJ-05", rel, 1, "a provisioner runs on apply"))
    return hits, used, required


def is_override(name: str) -> bool:
    return name in ("override.tf", "override.tf.json") or name.endswith(("_override.tf", "_override.tf.json"))


SKIP_DIRS = {".git", ".terraform"}


def inspect(root: Path, allowed: tuple[str, ...] = ALLOWED_PROVIDERS, label: str | None = None,
            root_module: bool = True) -> dict:
    """Every Terraform file under root that Terraform could load (local modules included).
    root_module=False: root holds downloaded modules, none of which gets the gate's provider override."""
    root = Path(root)
    label = label or root.name
    allowed_l = {a.lower() for a in allowed}
    hits: list[Hit] = []
    used: dict[tuple[str, str], int] = {}
    required: dict[str, str] = {}
    files = 0
    texts: dict[Path, str] = {}
    for path in sorted(root.rglob("*")):
        rel = f"{label}/{path.relative_to(root).as_posix()}"
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink():
            hits.append(Hit("GJ-07", rel, 1, "a symlink: its target could be any file on the runner"))
            continue
        if path.is_file() and path.name.endswith((".tf", ".tf.json")):
            texts[path] = path.read_text(encoding="utf-8", errors="replace")
    modules: dict[Path, str] = {}
    for path, text in texts.items():
        modules[path.parent] = modules.get(path.parent, "") + "\n" + text
    for path, text in texts.items():
        rel = f"{label}/{path.relative_to(root).as_posix()}"
        files += 1
        if is_override(path.name):
            hits.append(Hit("GJ-04", rel, 1, "an override file merges over the gate's own settings"))
        scan = _scan_json if path.name.endswith(".json") else _scan_hcl
        h, u, r = scan(rel, text, modules[path.parent], root_module and path.parent == root)
        hits += h
        for name, line in u.items():
            used.setdefault((name, rel), line)
        for name, src in r.items():
            required.setdefault(name, src)
    seen = set()
    for (name, rel), line in sorted(used.items(), key=lambda kv: (kv[0][1], kv[1])):
        if name in BUILTIN or name in seen:
            continue
        seen.add(name)
        src = _source(required.get(name, f"hashicorp/{name}"))
        if src not in allowed_l:
            hits.append(Hit("GJ-01", rel, line, f"provider {src!r} is not on the allow-list"))
    for name, src in required.items():
        if _source(src) not in allowed_l and name not in seen:
            hits.append(Hit("GJ-01", "required_providers", 1, f"provider {_source(src)!r} is not on the allow-list"))
    hits.sort(key=lambda h: (h.law, h.file, h.line))
    return {
        "files": files,
        "allowed_providers": list(allowed),
        "hits": [h.__dict__ for h in hits],
        "blocked": any(h.law in BLOCKING for h in hits),
    }


def find_root(folder: Path) -> Path:
    """The repository a folder belongs to: the nearest parent holding .git (a folder, or a worktree's file).
    Found by looking, not by running git in an untrusted checkout."""
    folder = Path(folder).resolve()
    return next((p for p in (folder, *folder.parents) if (p / ".git").exists()), folder)


def _local_calls(folder: Path) -> list[tuple[str, Path, int]]:
    """(source, file, line) of every module call in this module folder that uses a local path."""
    out = []
    for path in sorted([*folder.glob("*.tf"), *folder.glob("*.tf.json")]):
        if path.is_symlink() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.name.endswith(".json"):
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            mods = doc.get("module") if isinstance(doc, dict) else None
            for block in mods if isinstance(mods, list) else [mods] if isinstance(mods, dict) else []:
                for spec in block.values() if isinstance(block, dict) else []:
                    if isinstance(spec, dict) and isinstance(spec.get("source"), str):
                        out.append((spec["source"], path, 1))
        else:
            for m in _MODULE.finditer(text):
                src = _SOURCE.search(text[m.end():m.end() + 2000])
                if src:
                    out.append((src.group(1), path, _line(text, m.start())))
    return [o for o in out if o[0].startswith(("./", "../"))]


def local_modules(folders: list[Path], root: Path) -> tuple[list[Path], list[Hit]]:
    """The local modules the folders call, and those modules call, that live outside the folders
    themselves (the gate copies those too). Each must resolve inside the repository, through no link."""
    root = Path(root).resolve()
    covered = [Path(f).resolve() for f in folders]
    queue, found, hits = list(covered), [], []
    while queue:
        here = queue.pop(0)
        for src, path, line in _local_calls(here):
            rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name
            target = Path(os.path.normpath(here / src))
            if not target.is_relative_to(root):
                hits.append(Hit("GJ-08", rel, line, f"module source {src!r} resolves outside the repository"))
                continue
            links = [p for p in (target, *target.parents) if p.is_relative_to(root) and p != root and p.is_symlink()]
            if links:
                hits.append(Hit("GJ-07", rel, line, f"module source {src!r} goes through a link ({links[-1].name})"))
                continue
            if not target.is_dir() or any(target == c or target.is_relative_to(c) for c in covered):
                continue  # missing (init will say so), or already copied with its caller
            covered.append(target)
            found.append(target)
            queue.append(target)
    return found, hits


def merge(results: list[dict]) -> dict:
    """One verdict for several folders planned together."""
    return {
        "files": sum(r["files"] for r in results),
        "allowed_providers": results[0]["allowed_providers"] if results else list(ALLOWED_PROVIDERS),
        "hits": [h for r in results for h in r["hits"]],
        "blocked": any(r["blocked"] for r in results),
    }


def findings(result: dict) -> list[dict]:
    """Gjallarhorn hits as Heimdall findings (same shape as Tyr's)."""
    out = []
    for h in result["hits"]:
        lw = LAWS[h["law"]]
        out.append({
            "law": lw.id, "title": lw.title, "severity": lw.severity, "control": lw.control, "csf": lw.csf,
            "resource": h["file"], "address": h["file"], "message": h["message"], "fix": lw.fix,
            "source": "gjallarhorn", "file": h["file"], "line": h["line"],
        })
    return out


def aws_providers(text: str) -> list[str | None]:
    """The alias of every `provider "aws"` block in an HCL file (None for the default), however it's spelled:
    the gate writes an override for each, so none of them can keep endpoints of its own."""
    out: list[str | None] = []
    for m in re.finditer(rf'(?<![\w.-])provider{_LABEL}{_WS}\{{', text, re.S):
        if (m.group(1) if m.group(1) is not None else m.group(2)) != "aws":
            continue
        alias = re.search(rf'(?<![\w.-])alias{_WS}={_WS}"([^"]+)"', _body(text, m.end()), re.S)
        out.append(alias.group(1) if alias else None)
    return out


def cli_config(allowed: tuple[str, ...] = ALLOWED_PROVIDERS) -> str:
    """Terraform CLI configuration: install only allow-listed providers (the second lock on the door)."""
    include = ", ".join(f'"registry.terraform.io/{a}"' for a in allowed)
    return ("# written by bifrost: Terraform may install only these providers\n"
            f"provider_installation {{\n  direct {{\n    include = [{include}]\n  }}\n}}\n")

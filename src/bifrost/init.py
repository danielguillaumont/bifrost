"""bifrost init: put Heimdall in front of a repository's Terraform with one command.

It writes a GitHub Actions workflow that runs the gate on every pull request, with the
Action pinned to the full commit SHA of a release (a tag can be moved; a SHA can't),
least-privilege job permissions, and the checkout's token kept off disk.
"""

from __future__ import annotations

import re
import subprocess

REPO = "danielguillaumont/bifrost"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
UPLOAD_SARIF = "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7"
_SHA = re.compile(r"[0-9a-f]{40}")
_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")


def release_sha(version: str) -> str | None:
    """The commit a release tag points at, asked of GitHub (an annotated tag's ^{} line is the commit)."""
    try:
        out = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{REPO}", f"refs/tags/v{version}*"],
                             capture_output=True, text=True, timeout=30, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    refs = dict(reversed(line.split("\t", 1)) for line in out.splitlines() if "\t" in line)
    sha = refs.get(f"refs/tags/v{version}^{{}}") or refs.get(f"refs/tags/v{version}")
    return sha if sha and _SHA.fullmatch(sha) else None


def workflow(paths: list[str], sha: str, version: str, fail_on: str = "high") -> str:
    if not _SHA.fullmatch(sha):
        raise ValueError("the Action must be pinned to a full 40-character commit SHA")
    for p in paths:
        if not _PATH.fullmatch(p) or ".." in p.split("/"):
            raise ValueError(f"not a plain folder path inside the repository: {p!r}")
    return f"""# Heimdall: Terraform security gate (written by `bifrost init`)
# Plans the Terraform in a local AWS emulator (no cloud credentials), checks it against policy-as-code
# laws and IAM attack paths, and keeps one comment on each pull request with what that change adds.
name: Heimdall

on:
  pull_request:
  push:
    branches: [main]

permissions: {{}}

concurrency:
  group: heimdall-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  gate:
    name: Heimdall gate
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write      # the comment
      security-events: write    # SARIF -> code scanning
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false   # no token on disk while the pull request's Terraform is read
      - uses: {REPO}@{sha} # v{version}
        with:
          path: {" ".join(paths)}
          fail-on: {fail_on}
      - uses: {UPLOAD_SARIF}
        if: always()
        with:
          sarif_file: heimdall.sarif
          category: heimdall
"""

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.png">
  <img alt="Bifröst: cloud security that proves itself" src="docs/brand/banner-light.png">
</picture>

**A cloud security pipeline for AWS, told as a Norse saga: predict, prevent, detect, respond, recover, prove.**

One command builds a small AWS environment with Terraform, maps every way an identity could become admin, attacks it with a leaked key, catches the attacker, throws them out, restores the stolen data, proves a set of organization guardrails would have stopped it without breaking anything, and produces a hashed CIS / NIST evidence pack. It runs on your laptop against a local AWS emulator. No AWS account and no cost.

[![ci](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml)
[![codeql](https://github.com/danielguillaumont/bifrost/actions/workflows/codeql.yml/badge.svg)](https://github.com/danielguillaumont/bifrost/actions/workflows/codeql.yml)
[![website](https://github.com/danielguillaumont/bifrost/actions/workflows/pages.yml/badge.svg)](https://danielguillaumont.github.io/bifrost/)

**[Website](https://danielguillaumont.github.io/bifrost/)** · **[Live dashboard](https://danielguillaumont.github.io/bifrost/reports/dashboard.html)** from the latest CI run · **[Ragnarök scorecard](https://danielguillaumont.github.io/bifrost/reports/ragnarok.html)** · **[Postmortem](https://danielguillaumont.github.io/bifrost/reports/postmortem.md)** · **[Compliance report](https://danielguillaumont.github.io/bifrost/reports/compliance.md)** · **[Brand](docs/BRAND.md)**

![The Hliðskjálf dashboard](docs/dashboard.png)

---

## The story in one paragraph

**Asgard** is a small AWS account: a VPC, an encrypted S3 bucket of customer records (**Baldr's vault**), CloudTrail, KMS, and an app (**Freyr**) that runs on an EC2 role fenced in by a permissions boundary. **Heimdall** checks every Terraform change before deploy and blocks Loki's pull request, which would open a path from *any GitHub repository* to admin. **Frigg**, who knows every fate, maps the attack paths in the live account and names the one that matters: Höðr's hand-made user can write itself any policy. That evening Höðr pushes his dotfiles to GitHub, `~/.aws/credentials` included. **Loki** scrapes the key and walks exactly the path Frigg predicted: admin, audit log off, backdoor, steal, encrypt for ransom. **Muninn** spots every step. **Thor** locks Loki out and proves it. **Mimir** restores every file and checks its hash. **Gleipnir**, the chain that bound the wolf, replays the real audit trail through seven organization guardrails (SCPs): 45 of 46 attack calls stopped, 0 of 378 legitimate calls broken. A last console change is reverted automatically, and **the Norns** write the postmortem, the compliance report and a tamper-evident evidence pack.

Then **Ragnarök** asks whether any of it actually works beyond the one attack it was built for: six more attack scenarios, each scored on prediction, prevention and detection, with the previous release's controls and the current ones on the same recording.

> In the myth, Loki can't hurt Baldr himself, so he guides blind Höðr's hand with a mistletoe dart. Here, the "mistletoe" is one over-broad IAM permission (`iam:PutUserPolicy` on `*`) on Höðr's hand-made user.

## The eleven acts

| Act | Who | What happens | Security job | Real-world equivalent |
|---|---|---|---|---|
| 1 | **Heimdall** | Scans the Terraform plan with 19 rules **and** an attack-path analysis; Loki's PR is blocked because it opens a new path to admin. The repo is secret-scanned | Shift-left, policy as code | Checkov, OPA, PMapper, gitleaks |
| 2 | **Bifröst** | `terraform apply` builds Asgard (48 resources) | Infrastructure as code | Terraform in CI/CD |
| 3 | **Freyr** | The app writes 12 records with **temporary role credentials** (no access keys); Höðr leaks his | Workload identity | EC2 instance roles, IMDSv2 |
| 4 | **Huginn · Frigg** | Live posture + drift; **Frigg builds the IAM graph and predicts the attack path** and its choke point | CSPM, CIEM, attack-path analysis | Wiz, Security Hub, PMapper |
| 5 | **Loki** | Scrapes the public repo, then 8 real API calls checked by IAM, each labelled with MITRE ATT&CK | Red team | Stratus Red Team |
| 6 | **Muninn** | 15 detections → 11 alerts → **1** incident; confirms the predicted path was walked | Threat detection | GuardDuty, a SIEM |
| 7 | **Thor** | Preserve evidence, quarantine, repair, **replay Loki's keys to prove they're dead**, eradicate | Incident response (NIST 800-61) | SOAR |
| 8 | **Mimir** | Restore from S3 versions; 12/12 SHA-256 match; RPO 0 | Backup and recovery | S3 Versioning, AWS Backup |
| 9 | **Gleipnir** | **Replays the real trail through 7 SCPs and an RCP** with an IAM policy engine: what they'd block, what they'd break | Preventive guardrails | AWS Organizations SCPs |
| 10 | **Huginn** | On-call opens SSH to the internet; a real-time rule fires and **it is reverted automatically**; no drift, no attack paths, 100/100 | Auto-remediation, verification | EventBridge + Lambda, Config |
| 11 | **The Norns** | Postmortem, CIS v3.0.0 + NIST 800-53 assessment, SHA-256 evidence pack, dashboard | Governance, audit evidence | Audit Manager, Security Hub |

## Ragnarök: proving the controls work

One attack proves little when the defenses were written for it. `bifrost ragnarok` builds a fresh Asgard, plants six weaknesses and detonates six attack scenarios between ordinary traffic (the app, the pipeline, the posture scanner, engineers on the VPN). Each scenario comes from its own source IP, so every CloudTrail record is labelled attack or benign by construction. Every layer is scored, twice on the same recording: with the controls v3.0 shipped and with today's.

| | v3.0 controls | current |
|---|---:|---:|
| **Predicted**: Frigg had a critical/high path from the foothold to the objective before the attack | 2/6 | **4/6** |
| **Prevented**: the SCP replay denies a step at or before the objective | 4/6 | **6/6** |
| **Detected** | 4/6 | **6/6** |
| **Detected before the objective** | 3/6 | **6/6** |
| Attack steps detected | 7/19 | **15/19** |
| False-positive alerts on benign traffic | 0 | **0** |
| Benign calls the guardrails would break | 0/387 | **0/387** |

| Scenario | ATT&CK | What v3.0 missed | What closed it |
|---|---|---|---|
| R1 Leaked key escalates itself to admin | T1098.003, T1136.003, T1530 | nothing: this is the saga's own attack | (v4 adds nothing here; it is the control group) |
| R2 Stolen EC2 instance credentials used from the internet | T1552.005, T1530 | not prevented; seen only at the bulk read | SCP 06 (instance credentials only via their own VPC's endpoint) + an S3 gateway endpoint; MUN-10 |
| R3 Bucket policy rewritten to grant an outside account | T1537 | neither prevented nor detected, nor predicted | SCP 07 (resource policies only through the pipeline), an **RCP** so the vault only answers to the organization; MUN-11 real-time; a Frigg edge to an "outside account" node |
| R4 Trust-policy hijack of the app role | T1098, T1078.004 | prevented, never seen | MUN-12 real-time, MUN-15 (workload role assumed by a person); Frigg flags identity takeovers |
| R5 Alert blinding: the alarms are switched off first | T1562.001, T1562.008 | seen two steps late | MUN-13 real-time on the `muninn-*` rules and the alert topic |
| R6 Helpdesk mints a key for the break-glass admin | T1098.001, T1078.004 | the minted key's use from the internet unseen | MUN-14 (a new key's first call comes from the internet) |

The first run also found two real bugs before anything shipped: the new IAM-event forwarder (IAM delivers events to EventBridge only in `us-east-1`) would have been broken by the data-residency SCP, and the policy engine let an identity policy alone assume a role whose trust policy didn't name the caller. The `ragnarok` CI job fails if a scenario the v3.0 controls caught stops being caught, on any false positive, or on any broken benign call. [Scorecard from the latest run](https://danielguillaumont.github.io/bifrost/reports/ragnarok.html).

![The Ragnarök scorecard](docs/ragnarok.png)

## Use Heimdall on your own Terraform

The gate is a GitHub Action. It plans your Terraform in the local emulator (no AWS credentials), and keeps one comment on each pull request up to date with only what **that change** adds compared with its base branch: new findings, new IAM attack paths, and what it fixed. Pre-existing debt is reported but doesn't block.

```yaml
permissions:
  contents: read
  pull-requests: write       # the comment
  security-events: write     # SARIF → code scanning
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: danielguillaumont/bifrost@v4.0.0
    with:
      path: terraform/prod     # one or more folders, planned together
      fail-on: high
  - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
    if: always()
    with: { sarif_file: heimdall.sarif, category: heimdall }
```

Inputs reach the scripts only through environment variables (no expression injection), and the comment is skipped for forks and Dependabot, whose tokens are read-only. Your Terraform needs no changes: the gate writes Terraform override files that point every `aws` provider (aliases too) at the emulator and swap the backend for a local one, so an S3 backend or another region just works. Limits: the folder is planned on its own, so modules referenced by a relative path outside it (`../modules/x`) aren't resolved yet, and data sources the emulator doesn't serve fail the plan. Locally: `bifrost gate <folders> --base base.json --comment comment.md`.

## What makes it more than a demo

- **A real IAM policy engine** ([`forseti.py`](src/bifrost/forseti.py)): AWS's evaluation logic (explicit deny, SCPs, resource policies, permissions boundaries, session policies), condition operators with `IfExists`/`ForAllValues`/`ForAnyValue`/`Null`, policy variables, `NotAction`/`NotResource`/`NotPrincipal`. Frigg and Gleipnir are both built on it, and it has its own tests.
- **Attack paths, not just findings** ([`frigg.py`](src/bifrost/frigg.py)): a graph of who can become whom (self-policy, `CreatePolicyVersion`, minting another user's key, `AssumeRole`, rewriting trust, `PassRole` to EC2/Lambda, creating identities), searched breadth-first from every real entry point (access keys, OIDC trusts, wildcard trusts, workloads) to admin and the crown jewels. It reports the **one statement to delete** that breaks the most paths, and diffs paths between `main` and a PR.
- **Guardrails proven before rollout** ([`gleipnir.py`](src/bifrost/gleipnir.py), [`terraform/gleipnir`](terraform/gleipnir)): seven deny-list SCPs and a resource control policy, each checked against AWS's 5,120-character limit, replayed against every CloudTrail record of the run. The answer to "will this SCP break production?" is a number, not a guess.
- **Permission-boundary delegation** ([`iam.tf`](terraform/asgard/iam.tf)): the GitHub OIDC deploy role can create workload roles **only** with the boundary attached, can't touch its own role or the boundary, and can only pass roles to EC2. Frigg proves the pipeline has no path to admin.
- **Measured, not asserted** ([`ragnarok.py`](src/bifrost/ragnarok.py)): attack emulation with ground-truth labels, so every control has a prevention rate, a detection rate, a time-to-detect in steps, and a false-positive count, compared release over release in CI.
- **A data perimeter** ([`terraform/gleipnir`](terraform/gleipnir), [`network.tf`](terraform/asgard/network.tf)): instance credentials only work through their own VPC's endpoint (`aws:ec2InstanceSourceVPC`), resource policies change only through the pipeline, and a resource control policy keeps the vault's data inside the organization even if a bucket policy is rewritten.
- **Compliance as code with evidence** ([`compliance.py`](src/bifrost/compliance.py)): 19 CIS AWS Foundations v3.0.0 and 18 NIST SP 800-53 Rev. 5 controls, each tied to the rule, detection, guardrail or check that proves it; every report hashed into a manifest that `bifrost verify-evidence` re-checks.

## Run it

You need Python 3.11+ and [Terraform](https://developer.hashicorp.com/terraform/install).

```bash
git clone https://github.com/danielguillaumont/bifrost && cd bifrost
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
bifrost saga                                       # ~2 minutes; open runtime/reports/dashboard.html
```

Or with Docker (Terraform and the AWS provider are inside the image):

```bash
docker build -t bifrost .
docker run --rm -v "$PWD/runtime:/bifrost/runtime" bifrost saga
```

| Command | What it does |
|---|---|
| `bifrost saga` | The whole story, end to end |
| `bifrost ragnarok` | Detonate the six attack scenarios and score every control layer (`--min-prevented`, `--min-detected`, `--max-false-positives` for CI) |
| `bifrost gate terraform/asgard` | Heimdall on any Terraform folder: rules + attack paths → SARIF |
| `bifrost gate … --base base.json --comment pr.md` | Only what a change adds vs. its base branch, as a PR comment (what the Action runs) |
| `bifrost gate --plan plan.json` | Heimdall on a real `terraform show -json` plan |
| `bifrost paths --plan plan.json` / `--live` | Frigg's attack paths in a plan or a **real** account (`--with-guardrails` to apply the SCPs) |
| `bifrost guardrails cloudtrail/*.json.gz` | Gleipnir: replay a **real** CloudTrail export through the SCPs before rolling them out |
| `bifrost leaks . --sarif leaks.sarif` | Secret scan of a folder |
| `bifrost muninn cloudtrail/*.json.gz` | Muninn on a **real** CloudTrail export |
| `bifrost huginn --live` | Huginn on a **real** AWS account (read-only calls, your credentials) |
| `bifrost verify-evidence` | Re-hash the last run's evidence pack |
| `bifrost laws` | List every rule, detection, guardrail and scenario |
| `pytest` | 76 tests, including the full saga |

## What's real and what's simulated

| Real | Simulated (and why) |
|---|---|
| Terraform code: it deploys to real AWS unchanged (leave `aws_endpoint` empty) | AWS itself: [moto](https://github.com/getmoto/moto) runs AWS's APIs locally, so the attack is safe and free |
| IAM decisions: every call is signed (SigV4) and checked against identity policies, trust policies and explicit Deny; role sessions use real temporary credentials | CloudTrail: moto has no recorder, so **Ratatoskr**, a small proxy, writes one CloudTrail-format record per API call |
| CloudTrail record format: Muninn and Gleipnir run unchanged on a real export | EC2's instance metadata service: a stand-in principal assumes the app's role, logged as `AWSService` like the real one |
| S3 versioning, KMS key states, CloudTrail start/stop, EventBridge rules, SNS | SCPs: moto has no Organizations enforcement, so Forseti evaluates them on the recorded calls (the same thing you'd do before a real rollout) |
| | Source IPs: each actor tags its traffic; the customer records and the leaked key's repo are synthetic |

Emulator gaps are patched openly in [`_moto_server.py`](src/bifrost/_moto_server.py): moto skips the `Bool` condition operator (so the TLS-only bucket guard is treated as satisfied at the proxy), crashes on `Service` principals in trust policies, treats a trust statement that doesn't name the caller as a Deny, and ignores tags sent inside `CreateBucket`.

## What's inside

```
terraform/asgard/      the AWS environment: network, storage, KMS, CloudTrail, IAM (EC2 role + boundary, GitHub OIDC), EventBridge detections
terraform/gleipnir/    seven Service Control Policies, one Resource Control Policy, the Organizations attachments
terraform/loki-pr/     Loki's "urgent" pull request (never deployed: Heimdall blocks it)
action.yml             the reusable GitHub Action (Heimdall on any Terraform repo, sticky PR comment)
src/bifrost/
  forseti.py           the IAM policy evaluation engine
  frigg.py             attack-path analysis (privilege-escalation graph)
  gleipnir.py          guardrail replay: CloudTrail → SCP decisions
  leaks.py             secret scanner (AWS keys, private keys, tokens; entropy-checked) → SARIF
  compliance.py        CIS v3.0.0 + NIST 800-53 mapping, evidence pack
  tyr.py               Tyr's laws: 19 rules, each mapped to Security Hub / CIS + NIST CSF
  model.py             one resource model fed by Terraform plans, Terraform state, or the live AWS API
  heimdall.py          the gate: laws + attack paths on the plan → SARIF + Markdown
  huginn.py            posture scan of the live account + drift against Terraform state
  loki.py              the attack, step by step (MITRE ATT&CK)
  muninn.py            15 detections over CloudTrail records + incident correlation
  ragnarok.py          attack scenarios + the predict / prevent / detect scorecard
  thor.py              the response playbook + auto-remediation
  mimir.py             restore from S3 versions with hash verification
  emulator.py          Yggdrasil: local AWS (moto) with IAM enforcement
  ratatoskr.py         the CloudTrail recorder (an HTTP proxy)
  saga.py              the eleven acts
  hlidskjalf.py        the dashboard, the scorecard + postmortem
  brand.py             the logo, the runes, and the Aurora design system (static/aurora.css)
site/                  the website (static, no build step; shares aurora.css with the reports)
scripts/               fixture refresh, brand images (banners, social card)
tests/                 unit tests on real plan JSON + the end-to-end saga
.github/workflows/     CI (lint, pip-audit, secrets, tests, gate, image scan, SBOM, provenance), CodeQL, Scorecard, website
docs/DESIGN.md         the design decisions and trade-offs
docs/THREAT_MODEL.md   STRIDE threat model of Asgard and of the pipeline itself
docs/BRAND.md          the brand and design system: logo, color, type, runes, rules
```

## Skills it shows

| Job-ad ask | Where |
|---|---|
| AWS IAM in depth: policy evaluation, boundaries, SCPs, OIDC federation, roles over keys | `forseti.py`, `iam.tf`, `terraform/gleipnir/` |
| Attack-path analysis, privilege escalation, CIEM | `frigg.py`, `bifrost paths` |
| Preventive guardrails at organization scale, safe rollout | `gleipnir.py`, `bifrost guardrails` |
| Data perimeter: SCPs, RCPs, VPC endpoints, instance-credential controls | `terraform/gleipnir/`, `network.tf` |
| Adversary emulation, purple teaming, detection coverage and precision metrics | `ragnarok.py`, the `ragnarok` CI job |
| Developer-facing security tooling (a reusable Action, PR feedback on only the new risk) | `action.yml`, `heimdall.diff` |
| Infrastructure as code (Terraform), drift detection | `terraform/`, Acts 2 and 10 |
| Policy as code, shift-left security in CI/CD | `tyr.py`, `heimdall.py`, the `heimdall` CI job → GitHub code scanning |
| Posture management and compliance (CIS v3.0.0, NIST 800-53, Security Hub, NIST CSF) | `tyr.py`, `compliance.py`, `compliance.md` |
| Logging, detection engineering, MITRE ATT&CK, real-time alerting | `ratatoskr.py`, `muninn.py`, `detection.tf` |
| Incident response, auto-remediation, blameless postmortems | `thor.py`, `postmortem.md` |
| Secrets management and leak detection | `leaks.py`, the `hygiene` CI job |
| Backup and disaster recovery, RPO / RTO, encryption | `mimir.py`, S3 versioning, KMS |
| Threat modelling | `docs/THREAT_MODEL.md` |
| Software supply chain: SAST, SBOM, image scanning, SLSA provenance, pinned actions | `codeql.yml`, `ci.yml` (`supply-chain` job), `scorecard.yml`, Dependabot |
| Python, testing, GitHub Actions, Docker | `src/`, `tests/`, `.github/workflows/`, `Dockerfile` |
| Communicating security: dashboards, scorecards and a design system shared by every report | `brand.py`, `static/aurora.css`, `site/`, `docs/BRAND.md` |

## License

MIT

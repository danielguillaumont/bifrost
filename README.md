# ᛒ Bifröst

**A cloud security pipeline for AWS, told as a Norse saga: predict, prevent, detect, respond, recover, prove.**

One command builds a small AWS environment with Terraform, maps every way an identity could become admin, attacks it with a leaked key, catches the attacker, throws them out, restores the stolen data, proves a set of organization guardrails would have stopped it without breaking anything, and produces a hashed CIS / NIST evidence pack. It runs on your laptop against a local AWS emulator. No AWS account and no cost.

[![ci](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml)
[![codeql](https://github.com/danielguillaumont/bifrost/actions/workflows/codeql.yml/badge.svg)](https://github.com/danielguillaumont/bifrost/actions/workflows/codeql.yml)
[![website](https://github.com/danielguillaumont/bifrost/actions/workflows/pages.yml/badge.svg)](https://danielguillaumont.github.io/bifrost/)

**🌐 [Website: the story with pictures](https://danielguillaumont.github.io/bifrost/)** · **📊 [Live dashboard from the latest CI run](https://danielguillaumont.github.io/bifrost/dashboard.html)** · **📝 [Postmortem](https://danielguillaumont.github.io/bifrost/reports/postmortem.md)** · **✅ [Compliance report](https://danielguillaumont.github.io/bifrost/reports/compliance.md)**

![The Hliðskjálf dashboard](docs/dashboard.png)

---

## The story in one paragraph

**Asgard** is a small AWS account: a VPC, an encrypted S3 bucket of customer records (**Baldr's vault**), CloudTrail, KMS, and an app (**Freyr**) that runs on an EC2 role fenced in by a permissions boundary. **Heimdall** checks every Terraform change before deploy and blocks Loki's pull request, which would open a path from *any GitHub repository* to admin. **Frigg**, who knows every fate, maps the attack paths in the live account and names the one that matters: Höðr's hand-made user can write itself any policy. That evening Höðr pushes his dotfiles to GitHub, `~/.aws/credentials` included. **Loki** scrapes the key and walks exactly the path Frigg predicted: admin, audit log off, backdoor, steal, encrypt for ransom. **Muninn** spots every step. **Thor** locks Loki out and proves it. **Mimir** restores every file and checks its hash. **Gleipnir**, the chain that bound the wolf, replays the real audit trail through five organization guardrails (SCPs): 45 of 46 attack calls stopped, 0 of 338 legitimate calls broken. A last console change is reverted automatically, and **the Norns** write the postmortem, the compliance report and a tamper-evident evidence pack.

> In the myth, Loki can't hurt Baldr himself, so he guides blind Höðr's hand with a mistletoe dart. Here, the "mistletoe" is one over-broad IAM permission (`iam:PutUserPolicy` on `*`) on Höðr's hand-made user.

## The eleven acts

| Act | Who | What happens | Security job | Real-world equivalent |
|---|---|---|---|---|
| 1 | **Heimdall** | Scans the Terraform plan with 19 rules **and** an attack-path analysis; Loki's PR is blocked because it opens a new path to admin. The repo is secret-scanned | Shift-left, policy as code | Checkov, OPA, PMapper, gitleaks |
| 2 | **Bifröst** | `terraform apply` builds Asgard (37 resources) | Infrastructure as code | Terraform in CI/CD |
| 3 | **Freyr** | The app writes 12 records with **temporary role credentials** (no access keys); Höðr leaks his | Workload identity | EC2 instance roles, IMDSv2 |
| 4 | **Huginn · Frigg** | Live posture + drift; **Frigg builds the IAM graph and predicts the attack path** and its choke point | CSPM, CIEM, attack-path analysis | Wiz, Security Hub, PMapper |
| 5 | **Loki** | Scrapes the public repo, then 8 real API calls checked by IAM, each labelled with MITRE ATT&CK | Red team | Stratus Red Team |
| 6 | **Muninn** | 9 detections → 10 alerts → **1** incident; confirms the predicted path was walked | Threat detection | GuardDuty, a SIEM |
| 7 | **Thor** | Preserve evidence, quarantine, repair, **replay Loki's keys to prove they're dead**, eradicate | Incident response (NIST 800-61) | SOAR |
| 8 | **Mimir** | Restore from S3 versions; 12/12 SHA-256 match; RPO 0 | Backup and recovery | S3 Versioning, AWS Backup |
| 9 | **Gleipnir** | **Replays the real trail through 5 SCPs** with an IAM policy engine: what they'd block, what they'd break | Preventive guardrails | AWS Organizations SCPs |
| 10 | **Huginn** | On-call opens SSH to the internet; a real-time rule fires and **it is reverted automatically**; no drift, no attack paths, 100/100 | Auto-remediation, verification | EventBridge + Lambda, Config |
| 11 | **The Norns** | Postmortem, CIS v3.0.0 + NIST 800-53 assessment, SHA-256 evidence pack, dashboard | Governance, audit evidence | Audit Manager, Security Hub |

## What makes it more than a demo

- **A real IAM policy engine** ([`forseti.py`](src/bifrost/forseti.py)): AWS's evaluation logic (explicit deny, SCPs, resource policies, permissions boundaries, session policies), condition operators with `IfExists`/`ForAllValues`/`ForAnyValue`/`Null`, policy variables, `NotAction`/`NotResource`/`NotPrincipal`. Frigg and Gleipnir are both built on it, and it has its own tests.
- **Attack paths, not just findings** ([`frigg.py`](src/bifrost/frigg.py)): a graph of who can become whom (self-policy, `CreatePolicyVersion`, minting another user's key, `AssumeRole`, rewriting trust, `PassRole` to EC2/Lambda, creating identities), searched breadth-first from every real entry point (access keys, OIDC trusts, wildcard trusts, workloads) to admin and the crown jewels. It reports the **one statement to delete** that breaks the most paths, and diffs paths between `main` and a PR.
- **Guardrails proven before rollout** ([`gleipnir.py`](src/bifrost/gleipnir.py), [`terraform/gleipnir`](terraform/gleipnir)): five deny-list SCPs, each checked against AWS's 5,120-character limit, replayed against every CloudTrail record of the run. The answer to "will this SCP break production?" is a number, not a guess.
- **Permission-boundary delegation** ([`iam.tf`](terraform/asgard/iam.tf)): the GitHub OIDC deploy role can create workload roles **only** with the boundary attached, can't touch its own role or the boundary, and can only pass roles to EC2. Frigg proves the pipeline has no path to admin.
- **Compliance as code with evidence** ([`compliance.py`](src/bifrost/compliance.py)): 19 CIS AWS Foundations v3.0.0 and 18 NIST SP 800-53 Rev. 5 controls, each tied to the rule, detection, guardrail or check that proves it; every report hashed into a manifest that `bifrost verify-evidence` re-checks.

## Run it

You need Python 3.11+ and [Terraform](https://developer.hashicorp.com/terraform/install).

```bash
git clone https://github.com/danielguillaumont/bifrost && cd bifrost
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
bifrost saga                                       # ~2 minutes; open runtime/reports/index.html
```

Or with Docker (Terraform and the AWS provider are inside the image):

```bash
docker build -t bifrost .
docker run --rm -v "$PWD/runtime:/bifrost/runtime" bifrost saga
```

| Command | What it does |
|---|---|
| `bifrost saga` | The whole story, end to end |
| `bifrost gate terraform/asgard` | Heimdall on any Terraform folder: rules + attack paths → SARIF |
| `bifrost gate --plan plan.json` | Heimdall on a real `terraform show -json` plan |
| `bifrost paths --plan plan.json` / `--live` | Frigg's attack paths in a plan or a **real** account (`--with-guardrails` to apply the SCPs) |
| `bifrost guardrails cloudtrail/*.json.gz` | Gleipnir: replay a **real** CloudTrail export through the SCPs before rolling them out |
| `bifrost leaks . --sarif leaks.sarif` | Secret scan of a folder |
| `bifrost muninn cloudtrail/*.json.gz` | Muninn on a **real** CloudTrail export |
| `bifrost huginn --live` | Huginn on a **real** AWS account (read-only calls, your credentials) |
| `bifrost verify-evidence` | Re-hash the last run's evidence pack |
| `bifrost laws` | List every rule, detection and guardrail |
| `pytest` | 53 tests, including the full saga |

## What's real and what's simulated

| Real | Simulated (and why) |
|---|---|
| Terraform code: it deploys to real AWS unchanged (leave `aws_endpoint` empty) | AWS itself: [moto](https://github.com/getmoto/moto) runs AWS's APIs locally, so the attack is safe and free |
| IAM decisions: every call is signed (SigV4) and checked against identity policies, trust policies and explicit Deny; role sessions use real temporary credentials | CloudTrail: moto has no recorder, so **Ratatoskr**, a small proxy, writes one CloudTrail-format record per API call |
| CloudTrail record format: Muninn and Gleipnir run unchanged on a real export | EC2's instance metadata service: a stand-in principal assumes the app's role, logged as `AWSService` like the real one |
| S3 versioning, KMS key states, CloudTrail start/stop, EventBridge rules, SNS | SCPs: moto has no Organizations enforcement, so Forseti evaluates them on the recorded calls (the same thing you'd do before a real rollout) |
| | Source IPs: each actor tags its traffic; the customer records and the leaked key's repo are synthetic |

Emulator gaps are patched openly in [`_moto_server.py`](src/bifrost/_moto_server.py): moto skips the `Bool` condition operator (so the TLS-only bucket guard is treated as satisfied at the proxy) and crashes on `Service` principals in trust policies.

## What's inside

```
terraform/asgard/      the AWS environment: network, storage, KMS, CloudTrail, IAM (EC2 role + boundary, GitHub OIDC), EventBridge detections
terraform/gleipnir/    five Service Control Policies + the Organizations attachments
terraform/loki-pr/     Loki's "urgent" pull request (never deployed: Heimdall blocks it)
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
  muninn.py            9 detections over CloudTrail records + incident correlation
  thor.py              the response playbook + auto-remediation
  mimir.py             restore from S3 versions with hash verification
  emulator.py          Yggdrasil: local AWS (moto) with IAM enforcement
  ratatoskr.py         the CloudTrail recorder (an HTTP proxy)
  saga.py              the eleven acts
  hlidskjalf.py        the dashboard + postmortem
tests/                 unit tests on real plan JSON + the end-to-end saga
.github/workflows/     CI (lint, pip-audit, secrets, tests, gate, image scan, SBOM, provenance), CodeQL, Scorecard, website
docs/DESIGN.md         the design decisions and trade-offs
docs/THREAT_MODEL.md   STRIDE threat model of Asgard and of the pipeline itself
```

## Skills it shows

| Job-ad ask | Where |
|---|---|
| AWS IAM in depth: policy evaluation, boundaries, SCPs, OIDC federation, roles over keys | `forseti.py`, `iam.tf`, `terraform/gleipnir/` |
| Attack-path analysis, privilege escalation, CIEM | `frigg.py`, `bifrost paths` |
| Preventive guardrails at organization scale, safe rollout | `gleipnir.py`, `bifrost guardrails` |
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

## License

MIT

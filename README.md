# ᛒ Bifröst

**A cloud security pipeline for AWS, told as a Norse saga.**

One command builds a small AWS environment with Terraform, guards it, attacks it, catches the attacker, throws them out, restores the stolen data, and proves everything is back to normal. It runs on your laptop against a local AWS emulator. No AWS account and no cost.

[![ci](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/bifrost/actions/workflows/ci.yml)
[![website](https://github.com/danielguillaumont/bifrost/actions/workflows/pages.yml/badge.svg)](https://danielguillaumont.github.io/bifrost/)

**🌐 [Website: the story with pictures](https://danielguillaumont.github.io/bifrost/)** · **📊 [Live dashboard from the latest CI run](https://danielguillaumont.github.io/bifrost/dashboard.html)** · **📝 [Postmortem](https://danielguillaumont.github.io/bifrost/reports/postmortem.md)**

![The Hliðskjálf dashboard](docs/dashboard.png)

---

## The story in one paragraph

**Asgard** is a small AWS account: a VPC, an encrypted S3 bucket of customer records (**Baldr's vault**), CloudTrail, KMS, and an app (**Freyr**). **Heimdall** checks every Terraform change before it's deployed and blocks a sneaky pull request from **Loki**. Later, an engineer's (**Höðr's**) old access key leaks. Loki uses it to make himself admin, switch off the audit log, add a backdoor, steal the data and encrypt it for ransom. **Muninn** spots every step in the audit trail. **Thor** locks Loki out automatically and proves it. **Mimir** restores every file from S3 versions and checks each one's SHA-256 hash. **Huginn** confirms the account matches its code again.

> In the myth, Loki can't hurt Baldr himself, so he guides blind Höðr's hand with a mistletoe dart. Here, the "mistletoe" is one over-broad IAM permission (`iam:PutUserPolicy` on `*`) on Höðr's hand-made user.

## The ten acts

| Act | Who | What happens | Security job | Real-world equivalent |
|---|---|---|---|---|
| 1 | **Heimdall** | Scans Terraform plans *before* deploy; Loki's PR is blocked with annotations on the exact lines | Shift-left, policy as code | Checkov, tfsec, OPA |
| 2 | **Bifröst** | `terraform apply` builds Asgard (34 resources) | Infrastructure as code | Terraform in CI/CD |
| 3 | **Freyr** | The app writes 12 customer records and keeps a SHA-256 ledger | Workload + data integrity | — |
| 4 | **Huginn** | Scans the live account and compares it with Terraform: finds Höðr's hand-made user | Posture (CSPM) + drift | AWS Config, Security Hub, Wiz |
| 5 | **Loki** | 8-step attack, each step a real API call checked by IAM, labelled with MITRE ATT&CK | Red team / threat model | Stratus Red Team |
| 6 | **Muninn** | Reads the audit trail: 8 detections → 10 alerts → **1** correlated incident | Threat detection | GuardDuty, a SIEM |
| 7 | **Thor** | Saves evidence, quarantines the identities, restarts logging, saves the KMS key, **replays Loki's keys to prove they're dead**, removes the backdoor | Incident response (NIST 800-61) | SOAR, Lambda responders |
| 8 | **Mimir** | Restores every object from S3 versions; 12/12 hashes match; RPO 0 | Backup and recovery | S3 Versioning, AWS Backup |
| 9 | **Huginn** | `terraform plan` says no drift; posture back to 100/100 | Verification | — |
| 10 | **The Norns** | Writes a blameless postmortem and the dashboard | Lessons learned | — |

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
| `bifrost gate terraform/asgard` | Heimdall on any Terraform folder (plans it against the local AWS) |
| `bifrost gate --plan plan.json` | Heimdall on a real `terraform show -json` plan |
| `bifrost muninn cloudtrail/*.json.gz` | Muninn on a **real** CloudTrail export |
| `bifrost huginn --live` | Huginn on a **real** AWS account (read-only calls, your credentials) |
| `bifrost laws` | List every rule and detection |
| `pytest` | 21 tests, including the full saga |

## What's real and what's simulated

| Real | Simulated (and why) |
|---|---|
| Terraform code: it deploys to real AWS unchanged (leave `aws_endpoint` empty) | AWS itself: [moto](https://github.com/getmoto/moto) runs AWS's APIs locally, so the attack is safe and free |
| IAM decisions: every call is signed (SigV4) and checked against IAM policies, so `AccessDenied` and explicit Deny are real | CloudTrail: moto has no recorder, so **Ratatoskr**, a small proxy, writes one CloudTrail-format record per API call |
| CloudTrail record format: Muninn's rules run unchanged on a real CloudTrail export | Source IPs: each actor tags its traffic so the trail shows realistic addresses (Loki uses a documentation-only IP range) |
| S3 versioning, KMS key states, CloudTrail start/stop, EventBridge rules, SNS | The customer records are synthetic |

One known emulator gap is handled openly: moto skips the `Bool` condition operator, which turned the vault's "deny non-HTTPS requests" guard into "deny everything." In the emulator, Ratatoskr acts as the TLS edge, and [`_moto_server.py`](src/bifrost/_moto_server.py) treats only that guard as satisfied.

## What's inside

```
terraform/asgard/      the AWS environment: network, storage, KMS, CloudTrail, IAM + GitHub OIDC role, EventBridge detections
terraform/loki-pr/     Loki's "urgent" pull request (never deployed: Heimdall blocks it)
src/bifrost/
  tyr.py               Tyr's laws: 18 security rules, each mapped to an AWS Security Hub control + NIST CSF
  model.py             one resource model fed by Terraform plans, Terraform state, or the live AWS API
  heimdall.py          the gate: rules on the plan → SARIF (GitHub PR annotations) + Markdown summary
  huginn.py            posture scan of the live account + drift against Terraform state
  loki.py              the attack, step by step (MITRE ATT&CK)
  muninn.py            8 detections over CloudTrail records + incident correlation
  thor.py              the response playbook
  mimir.py             restore from S3 versions with hash verification
  emulator.py          Yggdrasil: local AWS (moto) with IAM enforcement
  ratatoskr.py         the CloudTrail recorder (an HTTP proxy)
  saga.py              the ten acts
  hlidskjalf.py        the dashboard + postmortem
tests/                 unit tests on real plan JSON + the end-to-end saga
.github/workflows/     CI (tests, Heimdall gate → code scanning, Docker image) and the website
docs/DESIGN.md         the design decisions and trade-offs
```

## Skills it shows

| Job-ad ask | Where |
|---|---|
| AWS: IAM, S3, KMS, CloudTrail, VPC, EventBridge, SNS | `terraform/asgard/`, `huginn.py`, `thor.py` |
| Infrastructure as code (Terraform), drift detection | `terraform/`, Act 2, Act 9 |
| IAM least privilege, privilege escalation, OIDC for CI | `iam.tf` (scoped app user, GitHub OIDC role pinned to repo + branch), TYR-IAM-01…04 |
| Policy as code, shift-left security in CI/CD | `tyr.py`, `heimdall.py`, the `heimdall` CI job → GitHub code scanning |
| Posture management, compliance mapping (Security Hub FSBP, NIST CSF, CIS-style controls) | `tyr.py`, `bifrost laws` |
| Logging, detection engineering, MITRE ATT&CK | `ratatoskr.py`, `muninn.py`, `detection.tf` |
| Incident response, automation, blameless postmortems | `thor.py`, `postmortem.md` |
| Backup and disaster recovery, RPO / RTO, encryption | `mimir.py`, S3 versioning, KMS |
| Python, testing, GitHub Actions, Docker | `src/`, `tests/`, `.github/workflows/`, `Dockerfile` |
| Supply-chain hygiene | Actions pinned to commit SHAs, Dependabot, checksum-verified Terraform in the image, non-root container |

## License

MIT

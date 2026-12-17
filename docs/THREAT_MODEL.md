# Threat model

STRIDE over Asgard (the AWS workload) and over the delivery pipeline that builds it. Each threat names the control that addresses it and **where that control is proven**, which is the point: a threat model is only useful if every "mitigated" can be checked.

## Scope and data flow

```mermaid
flowchart LR
    subgraph GitHub
        PR[Pull request] --> CI[GitHub Actions<br/>gate · tests · scans]
        CI -- OIDC token<br/>sub = repo:…:ref:refs/heads/main --> STS
    end
    subgraph AWS["AWS account (Asgard)"]
        STS[STS] --> Deploy[bifrost-deploy role<br/>permissions-boundary delegation]
        Deploy --> TF[(Terraform-managed resources)]
        EC2[Freyr app on EC2] -- instance role<br/>temporary credentials --> Vault[(Baldr's vault<br/>S3 + KMS, versioned)]
        Humans[Engineers<br/>IAM users today] --> API[AWS APIs]
        API --> Trail[CloudTrail] --> Detect[Muninn + EventBridge rules] --> SNS[Gjallarhorn SNS]
        Detect --> Thor[Thor responder]
    end
    subgraph Org["AWS Organizations"]
        SCP[Gleipnir SCPs] -. ceiling on every call .-> API
    end
    Internet((Internet)) -.-> API
```

**Crown jewels:** the customer records in the vault, the KMS key that encrypts them, and the audit trail.
**Trust boundaries:** GitHub → AWS (OIDC), the internet → AWS APIs, the workload → the vault, the organization → the account (SCPs).

## Asgard (the workload)

| STRIDE | Threat | Control | Proven by |
|---|---|---|---|
| **S**poofing | A leaked long-term key is used from the internet | SCP 01 network perimeter for IAM users' keys; MUN-01 new external IP; Thor quarantine | Gleipnir replay (45/46 attack calls), `test_muninn`, Act 7 replay |
| Spoofing | Any GitHub repository assumes the deploy role | OIDC trust pins `aud` **and** `sub` to this repo's `main` | TYR-IAM-03, Frigg "ANY GitHub repository" entry, Loki's PR blocked |
| Spoofing | The app's credentials are stolen from a config file | The app has no keys: EC2 instance role, temporary credentials | TYR-IAM-05 (CIS 1.18), Act 3 |
| **T**ampering | Customer data overwritten (ransomware) | S3 versioning + SHA-256 ledger; MUN-07 | Act 8 (12/12 verified, RPO 0), `test_without_versioning_the_data_is_gone` |
| Tampering | Infrastructure changed by hand (ClickOps) | Drift detection against Terraform state; MUN-09 auto-revert for internet-open rules | Act 4 drift, Act 10 (`terraform plan` exit 0) |
| Tampering | Evidence altered after the incident | Evidence hashed before containment; evidence pack manifest | `bifrost verify-evidence`, `test_assessment_and_tamper_evident_evidence_pack` |
| **R**epudiation | Attacker stops the audit trail | SCP 02 protects CloudTrail/EventBridge; MUN-04 real-time rule; trail owned by a separate account in production | Gleipnir, Act 6, DESIGN §11 |
| **I**nformation disclosure | Bulk read of the vault from outside | Vault policy (TLS-only, no public access), KMS encryption, MUN-06 | TYR-S3-0x laws, Act 6 |
| Information disclosure | Secrets committed to a repository | `bifrost leaks` in CI → code scanning; `.gitignore`; push protection (recommended) | `hygiene` CI job, Act 1 |
| Information disclosure | Data copied to another region | SCP 05 data residency (ca-central-1 / ca-west-1) | Gleipnir |
| **D**enial of service | KMS key scheduled for deletion (crypto-shredding) | SCP 03; MUN-08 real-time rule; Thor cancels and re-enables | Act 7, Gleipnir |
| **E**levation of privilege | Identity writes itself an admin policy | Least privilege (TYR-IAM-01/02), SCP 04 (IAM changes only through the pipeline), Frigg choke point | Frigg PATH-01, Gleipnir (`paths_open_with = 0`) |
| Elevation of privilege | Pipeline creates an unbounded admin role | Permissions-boundary delegation; deny on own role and boundary | Frigg on the `main` plan: no path to admin, `test_a_permissions_boundary_caps_what_a_pipeline_can_create` |

## The pipeline itself

| STRIDE | Threat | Control | Proven by |
|---|---|---|---|
| Spoofing | A compromised third-party action steals the token | Every action pinned to a commit SHA; workflow token `contents: read` by default | `ci.yml`, OpenSSF Scorecard |
| Tampering | A vulnerable or malicious dependency | Dependabot (pip, actions, Terraform, Docker); `pip-audit`; Grype on the image; Terraform checksum-verified in the Dockerfile | `hygiene` and `supply-chain` jobs |
| Tampering | A build artifact swapped after CI | SLSA build provenance attestation (Sigstore) for the wheel; SBOM (SPDX) for the image | `supply-chain` job, `gh attestation verify` |
| Information disclosure | Code flaws in the tool itself | CodeQL (`security-extended`) for Python and the workflows; ruff | `codeql.yml` |
| Elevation of privilege | Container escape or abuse | Non-root user (uid 10001), slim base image | Smoke test in CI |

## Accepted risks and gaps

| Risk | Why accepted | What would close it |
|---|---|---|
| `sts:GetCallerIdentity` can't be denied | AWS design; it reveals only the caller's own identity | Detect it (MUN-01) rather than prevent it |
| Humans still have IAM users | The scenario needs one; it is the root cause in the postmortem | IAM Identity Center |
| The emulator is not AWS | IAM, trails and SCP effects are modelled, not native | The Terraform deploys to a real sandbox account unchanged |
| Forseti doesn't model ABAC on resource tags, RCPs or VPC endpoint policies | Not used in Asgard | Extend the engine before relying on it for those |
| Break-glass (Odin) can do anything | By design, exempted in every SCP, reported as an exception | Hardware MFA, a two-person rule, alerting on every use |

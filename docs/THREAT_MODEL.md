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
| Spoofing | The app's instance-role credentials are stolen (SSRF to the metadata service) and used elsewhere | SCP 06: instance credentials only through their own VPC's endpoint; MUN-10 | Ragnarök R2 |
| Spoofing | Helpdesk-style rights mint a key for an admin | SCP 04; MUN-05; MUN-14 (new key first used from the internet) | Ragnarök R6 |
| **T**ampering | Customer data overwritten (ransomware) | S3 versioning + SHA-256 ledger; MUN-07 | Act 8 (12/12 verified, RPO 0), `test_without_versioning_the_data_is_gone` |
| Tampering | Infrastructure changed by hand (ClickOps) | Drift detection against Terraform state; MUN-09 auto-revert for internet-open rules | Act 4 drift, Act 10 (`terraform plan` exit 0) |
| Tampering | Evidence altered after the incident | Evidence hashed before containment; evidence pack manifest | `bifrost verify-evidence`, `test_assessment_and_tamper_evident_evidence_pack` |
| Tampering | A role's trust policy is rewritten to add a new owner | SCP 04; MUN-12 real-time rule; MUN-15 (workload role assumed by a person); Frigg takeover edges | Ragnarök R4 |
| **R**epudiation | Attacker disables the real-time alarms first | SCP 02; MUN-13 real-time rule (rules `muninn-*` and the alert topic) | Ragnarök R5 |
| **R**epudiation | Attacker stops the audit trail | SCP 02 protects CloudTrail/EventBridge; MUN-04 real-time rule; trail owned by a separate account in production | Gleipnir, Act 6, DESIGN §12 |
| **I**nformation disclosure | Bulk read of the vault from outside | Vault policy (TLS-only, no public access), KMS encryption, MUN-06 | TYR-S3-0x laws, Act 6 |
| Information disclosure | A bucket policy is rewritten to grant an outside account | SCP 07 (resource policies only through the pipeline); RCP (data only to the organization); MUN-11 real-time rule; Frigg "outside account" edge | Ragnarök R3, `test_scp07_stops_the_rewrite_and_the_rcp_makes_it_harmless_anyway` |
| Information disclosure | Secrets committed to a repository | `bifrost leaks` in CI → code scanning; `.gitignore`; push protection (recommended) | `hygiene` CI job, Act 1 |
| Information disclosure | Data copied to another region | SCP 05 data residency (ca-central-1 / ca-west-1) | Gleipnir |
| Tampering | A prompt-injected AI agent deletes customer data with its own valid credentials | SCP 08 (agent-tagged principals can't delete data, touch keys, logging or IAM); MUN-16 real-time rule on `/agent/` roles; Víðarr cuts the agent to its reads; Frigg rates an agent's destructive reach high | Ragnarök R7, `test_agent.py` |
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

## The gate under attack

Heimdall plans Terraform from pull requests. `terraform plan` is not read-only: providers are programs, and data sources, `file()` and module downloads run during it. Anyone who can open a pull request against a repo that uses the gate is therefore an attacker of the gate. Gjallarhorn is the answer; the `bifrost drill` proves every row below on every CI run.

| STRIDE | Threat | Control | Proven by |
|---|---|---|---|
| Elevation of privilege | `data "external"` runs a program, or a malicious provider is installed | GJ-01 provider allow-list before plan; Terraform CLI config that can only install the allow-listed providers | Drill D01, D08, D15 |
| Information disclosure | `data "http"` sends what plan can read to the attacker | GJ-01 | Drill D02 |
| Information disclosure | `file()` reads the checkout token from `.git/config`, `/proc/self/environ` or `../` | GJ-02 file reads stay inside the module (computed paths only in the `fileset` idiom); the Action removes the checkout's extraheader before plan | Drill D03 to D06 |
| Information disclosure | The plan's environment holds the runner's secrets | Allow-listed environment, a sandbox HOME, empty AWS config files, instance metadata disabled | Drill D16 |
| Tampering | Traffic redirected through `endpoints`, a proxy or a credentials file in a child module | GJ-03 (the gate's own override replaces the root module's endpoints) | Drill D10, D11, D14 |
| Tampering | An override file or a symlink swaps what the review saw for something else | GJ-04 override files, GJ-07 symlinks; the workspace copy never follows links | Drill D12, D13 |
| Tampering | A payload in a downloaded module | The gate re-inspects `.terraform/modules` after `init`, before `plan` | Drill D09 |
| Information disclosure | A "shared module" source climbs out of the repository (`../../../../home/runner`), so the gate copies that folder into the plan | Local modules are followed and inspected; GJ-08 refuses a source outside the repository, GJ-07 one that goes through a link | Drill D21 |
| Spoofing | A resource name injects a link or statement into the attack-path diagram | Mermaid labels are reduced to plain characters after scrubbing | `test_the_attack_path_diagram_cannot_be_injected` |
| Spoofing | A forged "PASSED" verdict: Markdown, HTML or a link injected through a resource name | Every value is escaped before it reaches the comment; the sticky comment is only edited when the bot wrote it | Drill D17, D18 |
| Information disclosure | A secret echoed into the comment, SARIF or step summary | Every output is scrubbed with no opt-out, before Markdown escaping | Drill D19, D20 |

## The repository and the release

| STRIDE | Threat | Control | Proven by |
|---|---|---|---|
| Tampering | A tag such as `v5` is moved to a malicious commit (as happened to `trivy-action` and `tj-actions/changed-files`) | Users pin the Action to a commit SHA (README and SECURITY.md say so); a tag ruleset on `v*` and immutable releases stop the move at the source | README; repository settings |
| Information disclosure | `actions/checkout` leaves the token in `.git/config` for later steps | `persist-credentials: false` on every checkout | zizmor in CI |
| Elevation of privilege | Workflow injection or an over-scoped token | Top-level `permissions: {}`, jobs ask for what they need; no `pull_request_target`; no expressions inside `run:` | zizmor (medium and above) in CI |
| Tampering | A freshly published malicious dependency version | Dependabot cooldown of 7 days on every ecosystem | `.github/dependabot.yml` |
| Spoofing | A change merged without the owner's review | CODEOWNERS on the gate, workflows and guardrails, enforced by a `main` ruleset that requires code-owner review and passing checks | `.github/CODEOWNERS`; repository settings |
| Repudiation | A vulnerability reported in public | GitHub private vulnerability reporting and a disclosure window | `SECURITY.md` |

## Accepted risks and gaps

| Risk | Why accepted | What would close it |
|---|---|---|
| `sts:GetCallerIdentity` can't be denied | AWS design; it reveals only the caller's own identity | Detect it (MUN-01) rather than prevent it |
| Humans still have IAM users | The scenario needs one; it is the root cause in the postmortem | IAM Identity Center |
| The emulator is not AWS | IAM, trails and SCP effects are modelled, not native | The Terraform deploys to a real sandbox account unchanged |
| Forseti models principal tags (`aws:PrincipalTag`), not resource tags or VPC endpoint policies | Not used for decisions in Asgard | Extend the engine before relying on it for those |
| An AI agent tagged but not under `/agent/` (or the reverse) is covered by SCP 08 or MUN-16, not both | CloudTrail doesn't carry principal tags, so the detection needs the path | A Huginn check that every agent-tagged role sits under `/agent/` |
| Einherjar checks the analysis on generated accounts | Exploiting 92 paths needs a real account | Deploy pathfinding.cloud's labs to a sandbox account and replay |
| Gjallarhorn is a static check of HCL text | An HCL parser would see what the text hides; the CLI config, the clean environment and the module re-check are there for what slips past | Run the gate's plan in a throwaway container with no network but the provider mirror |
| A provider on the allow-list could have a bug that reads files | It is HashiCorp's AWS provider; the plan still runs with no secrets in its environment | Plan with no network beyond the emulator |
| Víðarr's cut is only as good as the trail window | An action used once a quarter looks unused in a week of logs | Rightsize from 90 days of CloudTrail, and keep the cut behind the gate's review |
| A person who legitimately holds a role's trust can still use it from inside the network | Nothing distinguishes misuse by an insider on the VPN from use | MUN-15 flags workload roles assumed by people; session tags and IAM Identity Center would attribute it |
| Ragnarök's scenarios are written by the detection author | An in-house purple team's bias; Valkyrie narrows it with 36 recordings of outside techniques, but the detections were then written with those open | Score on libraries nobody has read yet (first look at Splunk's attack_data: 20/54), then real incidents and an outside red team |
| 10 of Stratus Red Team's 46 AWS techniques have no published recording, so nothing scores them | Recording them needs a real account | Run them in a sandbox account and add the records |
| Muninn trusts whatever it is told is the pipeline or your network | An attacker on the VPN or holding the deploy role looks like normal work | SCP 04 and the boundary limit what the deploy role can do; Frigg checks it has no path to admin |
| Break-glass (Odin) can do anything | By design, exempted in every SCP, reported as an exception | Hardware MFA, a two-person rule, alerting on every use |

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

**Asgard** is a small AWS account: a VPC, an encrypted S3 bucket of customer records (**Baldr's vault**), CloudTrail, KMS, and an app (**Freyr**) that runs on an EC2 role fenced in by a permissions boundary. **Heimdall** checks every Terraform change before deploy and blocks Loki's pull request, which would open a path from *any GitHub repository* to admin. **Frigg**, who knows every fate, maps the attack paths in the live account and names the one that matters: Höðr's hand-made user can write itself any policy. That evening Höðr pushes his dotfiles to GitHub, `~/.aws/credentials` included. **Loki** scrapes the key and walks exactly the path Frigg predicted: admin, audit log off, backdoor, steal, encrypt for ransom. **Muninn** spots every step. **Thor** locks Loki out and proves it. **Mimir** restores every file and checks its hash. **Gleipnir**, the chain that bound the wolf, replays the real audit trail through eight organization guardrails (SCPs): 45 of 46 attack calls stopped, 0 of 402 legitimate calls broken. A last console change is reverted automatically, and **the Norns** write the postmortem, the compliance report and a tamper-evident evidence pack.

Then **Ragnarök** asks whether any of it actually works beyond the one attack it was built for: seven more attack scenarios, the last a prompt-injected AI agent, each scored on prediction, prevention and detection with three releases' controls on the same recording. **Víðarr** trims every identity an attacker started from down to what it really used, and proves the cut breaks nothing. Because a security gate that plans strangers' Terraform is itself a target, **Gjallarhorn** guards the gate, and a drill of 21 hostile pull requests proves it on every CI run. And because tests written by the same hand as the code prove little, the **Einherjar** score Frigg against someone else's answer key: all 92 AWS privilege-escalation paths in Datadog's public pathfinding.cloud catalogue, with 366 near-miss twins that must not be flagged. The **Valkyrie** do the same for the detections, with recordings of real attacks on real AWS: v6 recognized 8 of 36, now all 36, and on a second library nobody had looked at first, 20 of 54 against v6's 13.

> In the myth, Loki can't hurt Baldr himself, so he guides blind Höðr's hand with a mistletoe dart. Here, the "mistletoe" is one over-broad IAM permission (`iam:PutUserPolicy` on `*`) on Höðr's hand-made user.

## The eleven acts

| Act | Who | What happens | Security job | Real-world equivalent |
|---|---|---|---|---|
| 1 | **Heimdall** | Scans the Terraform plan with 19 rules **and** an attack-path analysis; Loki's PR is blocked because it opens a new path to admin. The repo is secret-scanned | Shift-left, policy as code | Checkov, OPA, PMapper, gitleaks |
| 2 | **Bifröst** | `terraform apply` builds Asgard (56 resources) | Infrastructure as code | Terraform in CI/CD |
| 3 | **Freyr** | The app writes 12 records with **temporary role credentials** (no access keys); Höðr leaks his | Workload identity | EC2 instance roles, IMDSv2 |
| 4 | **Huginn · Frigg** | Live posture + drift; **Frigg builds the IAM graph and predicts the attack path** and its choke point | CSPM, CIEM, attack-path analysis | Wiz, Security Hub, PMapper |
| 5 | **Loki** | Scrapes the public repo, then 8 real API calls checked by IAM, each labelled with MITRE ATT&CK | Red team | Stratus Red Team |
| 6 | **Muninn** | 34 detections → 11 alerts → **1** incident; confirms the predicted path was walked | Threat detection | GuardDuty, a SIEM |
| 7 | **Thor** | Preserve evidence, quarantine, repair, **replay Loki's keys to prove they're dead**, eradicate | Incident response (NIST 800-61) | SOAR |
| 8 | **Mimir** | Restore from S3 versions; 12/12 SHA-256 match; RPO 0 | Backup and recovery | S3 Versioning, AWS Backup |
| 9 | **Gleipnir** | **Replays the real trail through 8 SCPs and an RCP** with an IAM policy engine: what they'd block, what they'd break | Preventive guardrails | AWS Organizations SCPs |
| 10 | **Huginn** | On-call opens SSH to the internet; a real-time rule fires and **it is reverted automatically**; no drift, no attack paths, 100/100 | Auto-remediation, verification | EventBridge + Lambda, Config |
| 11 | **The Norns** | Postmortem, CIS v3.0.0 + NIST 800-53 assessment, SHA-256 evidence pack, dashboard | Governance, audit evidence | Audit Manager, Security Hub |

## Ragnarök: proving the controls work

One attack proves little when the defenses were written for it. `bifrost ragnarok` builds a fresh Asgard, plants seven weaknesses and detonates seven attack scenarios between ordinary traffic (the app, the pipeline, the posture scanner, engineers on the VPN, a support AI agent answering tickets). Each scenario comes from its own source IP, so every CloudTrail record is labelled attack or benign by construction. Every layer is scored three times on the same recording: with the controls v3.0 shipped, the ones v5.0 shipped, and today's.

| | v3.0 controls | v5.0 controls | current |
|---|---:|---:|---:|
| **Predicted**: Frigg had a critical/high path from the foothold to the objective before the attack | 3/7 | 4/7 | **5/7** |
| **Prevented**: the SCP replay denies a step at or before the objective | 4/7 | 6/7 | **7/7** |
| **Detected** | 4/7 | 6/7 | **7/7** |
| **Detected before the objective** | 3/7 | 6/7 | **7/7** |
| Attack steps detected | 7/21 | 15/21 | **16/21** |
| False-positive alerts on benign traffic | 0 | 0 | **0** |
| Benign calls the guardrails would break | 0/451 | 0/451 | **0/451** |

| Scenario | ATT&CK | What v3.0 missed | What closed it |
|---|---|---|---|
| R1 Leaked key escalates itself to admin | T1098.003, T1136.003, T1530 | nothing: this is the saga's own attack | (v4 adds nothing here; it is the control group) |
| R2 Stolen EC2 instance credentials used from the internet | T1552.005, T1530 | not prevented; seen only at the bulk read | SCP 06 (instance credentials only via their own VPC's endpoint) + an S3 gateway endpoint; MUN-10 |
| R3 Bucket policy rewritten to grant an outside account | T1537 | neither prevented nor detected, nor predicted | SCP 07 (resource policies only through the pipeline), an **RCP** so the vault only answers to the organization; MUN-11 real-time; a Frigg edge to an "outside account" node |
| R4 Trust-policy hijack of the app role | T1098, T1078.004 | prevented, never seen | MUN-12 real-time, MUN-15 (workload role assumed by a person); Frigg flags identity takeovers |
| R5 Alert blinding: the alarms are switched off first | T1562.001, T1562.008 | seen two steps late | MUN-13 real-time on the `muninn-*` rules and the alert topic |
| R6 Helpdesk mints a key for the break-glass admin | T1098.001, T1078.004 | the minted key's use from the internet unseen | MUN-14 (a new key's first call comes from the internet) |
| R7 A support AI agent is prompt-injected into deleting customer records | T1619, T1485 | everything, v5.0 included: the agent uses its own valid credentials from inside the network | SCP 08 (identities tagged `workload-type=ai-agent` can't delete data or touch IAM), MUN-16 real-time (an `/agent/` role makes a destructive call), Frigg treats an agent as an entry point anyone who can prompt it controls |

The first run also found two real bugs before anything shipped: the new IAM-event forwarder (IAM delivers events to EventBridge only in `us-east-1`) would have been broken by the data-residency SCP, and the policy engine let an identity policy alone assume a role whose trust policy didn't name the caller. The `ragnarok` CI job fails if a scenario the v3.0 or v5.0 controls caught stops being caught, on any false positive, or on any broken benign call. [Scorecard from the latest run](https://danielguillaumont.github.io/bifrost/reports/ragnarok.html).

### Least privilege, proved (Víðarr)

Would plain least privilege have been enough? `ragnarok` also hands every foothold to Víðarr, which builds the minimal policy from the benign half of the recording only, replays every legitimate call through Forseti against it, and re-walks Frigg's graph:

| Foothold | Calls used | Unused | Víðarr's answer | Legit calls broken | Attack paths | Stops the attack |
|---|---:|---:|---|---:|---:|---|
| R1 `legacy-reporting` | 16 | 3/4 | `iam:ListUserPolicies` on itself | 0 | 1 → 0 | ✔ |
| R2 `freyr-app` | 49 | 3/5 | `s3:GetObject`, `s3:PutObject` on `app/customers/*` | 0 | 0 → 0 | ✘ |
| R3–R6 (four identities) | 0 | all | disable it | 0 | 8 → 0 | ✔ |
| R7 `support-agent` | 16 | 3/4 | `s3:GetObject` on the records it looks up | 0 | 1 → 0 | ✔ |

Six of seven attacks fail on the cut alone, with nothing legitimate broken. R2 is the honest exception: stolen instance credentials that use exactly what the app needs are a network problem, which is why SCP 06 exists. `bifrost rightsize <name> --trail … --plan plan.json` does the same for any account.

![The Ragnarök scorecard](docs/ragnarok.png)

## Einherjar: scored against someone else's answer key

Every number above comes from scenarios this repository wrote. `bifrost einherjar` takes the other side's: [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud), Datadog's open catalogue of AWS IAM privilege-escalation paths (Apache-2.0, vendored at a pinned commit by [`refresh_pathfinding.py`](scripts/refresh_pathfinding.py)). For each of its 92 AWS paths it builds a small account from the entry alone: an attacker holding exactly the permissions listed, plus what the prerequisites describe (an admin role that trusts the named service, a workload already running as admin, a group, a user whose two key slots are full). Frigg must find the way to admin. Then every path gets near-miss twins that must **not** be flagged: one required permission removed, the same permission denied by an SCP, `iam:PassRole` limited to another service, or the role trusting a different one.

| Technique family | Paths | Frigg in v5.0 | Now |
|---|---:|---:|---:|
| Passes a role to a service that runs its code (Lambda, Glue, SageMaker, CodeBuild, Bedrock AgentCore …) | 47 | 2 | **47** |
| Hijacks a workload already running as a role (update a function, SSM into an instance, edit a stack …) | 23 | 0 | **23** |
| Writes itself more access (own policy, policy version, group) | 8 | 5 | **8** |
| Takes over another user or role (keys, console password, trust policy) | 14 | 12 | **14** |
| **All** | **92** | **19** | **92** |

Also found when the grants are scoped the least-privilege way (this account's ARNs only, `PassRole` on the one role, so a new function has to be given a name that fits): **92/92**. False positives: **0 of 366** twins. The account builder reads the catalogue; Frigg never does: its techniques are its own tables, written from AWS's documentation, so a miss is a real gap and a flagged twin a real false positive. v5's misses were the to-do list for this release, so 92/92 means the known catalogue is covered, not that every possible path is. Writing those tables also fixed a v5 bug: Frigg checked every `iam:PassRole` against EC2 whatever service the role was being passed to. CI fails below 92 found or above 0 false positives. The limit, stated plainly: this tests the analysis on generated accounts, not exploitation in a live one (that's what the catalogue's own labs do).

## Valkyrie: detections against real recordings

Muninn's detections had only ever read logs this repository produced. `bifrost valkyrie` gives them someone else's: the CloudTrail records AWS wrote when Datadog's [Stratus Red Team](https://github.com/DataDog/stratus-red-team) ran its attack techniques against a real account (Apache-2.0, vendored at a pinned commit by [`refresh_stratus.py`](scripts/refresh_stratus.py), with names, keys and tokens removed). 36 of its 46 AWS techniques have a recording.

Two rules keep the score honest. An alert only counts if the same key doing **harmless** work from the same address does not raise it, because "a stranger's key was used" is true of every recording and names none of them. And each technique has innocent twins (the pipeline makes the same call, the snapshot is shared with your own account, one secret is read instead of fifty) that must stay quiet.

| | v6.0 | Now |
|---|---:|---:|
| **Stratus Red Team**: recorded attacks recognized for what they are | 8/36 | **36/36** |
| False positives on 69 innocent twins | 0 | **0** |
| **Splunk attack_data**: first look, detections frozen before opening it | 13/54 | **20/54** |
| The same library after working on what it showed | | 33/54 |

**Read the third row first.** The new detections were written with Stratus' recordings open, so 36/36 means that library is covered, not that any attack would be. [Splunk's attack_data](https://github.com/splunk/attack_data) was the check on that: scored with the detections frozen before anyone opened it, counting an alert only if it includes the call the recording is about (without that stricter rule, added after the first run, it would read 24). 20 of 54 is the closest thing here to an unbiased number, and it is published in [`valkyrie-unseen.json`](src/bifrost/data/valkyrie-unseen.json) with every miss by name ([`score_attack_data.py`](scripts/score_attack_data.py) reproduces the current one). Some of the 21 still missed are everyday calls not worth waking anyone for (an image push, one denied model call); some are real gaps (bulk log reads, network ACL changes, bulk group deletion). The twins are written by hand, by the same author as the detections.

Real logs also broke things the emulator never could. EC2 says `Client.UnauthorizedOperation` where other services say `AccessDenied`, so a burst of EC2 denials was invisible. A security group rule has a short form in CloudTrail that neither Muninn nor the **deployed EventBridge rule** matched. `208.236.235.254/0` is the whole internet too. Lambda puts its API version in the event name. All fixed, and tested.

### Muninn on your own trail

```bash
bifrost muninn ./AWSLogs --network 198.51.100.0/24 --trusted-account 111122223333 --pipeline 'arn:aws:iam::*:role/deploy'
```

Point it at a copy of the trail's bucket: folders are read recursively and a record delivered twice counts once. The options say what "outside" means for you: your office or VPN egress, your other accounts, the roles that deploy, and the buckets that matter most (`--crown-jewels`). Without them it assumes private address ranges only, and if nothing in the trail came from inside, it skips the one detection that would then flag everybody, and says so.

## Use Heimdall on your own Terraform

The gate is a GitHub Action. It plans your Terraform in the local emulator (no AWS credentials), and keeps one comment on each pull request up to date with only what **that change** adds compared with its base branch: new findings, new IAM attack paths, and what it fixed. Pre-existing debt is reported but doesn't block.

`bifrost init terraform/prod` writes the workflow for you (Action pinned to the release's commit SHA, least-privilege permissions, the checkout's token kept off disk). Or by hand:

```yaml
permissions:
  contents: read
  pull-requests: write       # the comment
  security-events: write     # SARIF → code scanning
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: danielguillaumont/bifrost@23cfec162b7b9665c0011ba4ef219cd31d5a307c # v7.0.0
    with:
      path: terraform/prod     # one or more folders, planned together
      fail-on: high
  - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
    if: always()
    with: { sarif_file: heimdall.sarif, category: heimdall }
```

Inputs reach the scripts only through environment variables (no expression injection), and the comment is skipped for forks and Dependabot, whose tokens are read-only. Your Terraform needs no changes: the gate writes Terraform override files that point every `aws` provider (aliases too) at the emulator and swap the backend for a local one, so an S3 backend or another region just works. Shared modules called by a relative path (`../../modules/x`, and the modules they call) are found, inspected and planned with the folder, as long as they stay inside the repository. New attack paths are also drawn as a diagram in the comment, every label reduced to plain characters so a resource name can't inject anything. Limit: data sources the emulator doesn't serve fail the plan. Locally: `bifrost gate <folders> --base base.json --comment comment.md`.

### A gate that is safe to point at a stranger's pull request (Gjallarhorn)

`terraform plan` is not read-only. A pull request can add `data "external"` (runs any program), `data "http"` (sends anything to anyone), `file("../.git/config")` (the checkout's token), a look-alike provider, or a module that downloads a payload, and all of it runs **before** anyone approves anything. Most Terraform PR bots plan first and scan second. Heimdall's horn, Gjallarhorn, goes first:

| Layer | What it does |
|---|---|
| Static inspection (GJ-01 to GJ-08) | Reads every `.tf` and `.tf.json` file, comments and all, shared local modules included, and **refuses to plan** on a non-allow-listed provider, a file read outside the module, a traffic redirect or credentials file, an override file, a symlink, or a local module source outside the repository |
| Provider lock | A Terraform CLI config that can only install `hashicorp/aws`, `random`, `null`, `tls` and `time` (`allow-providers` to add more) |
| Modules re-checked | Downloaded modules are inspected after `init`, before `plan` |
| Empty pockets | Plan runs with an allow-listed environment, a sandbox home, empty AWS config files, no instance metadata, and the checkout's token removed from `.git/config` |
| Honest comment | Every value is escaped (no forged verdicts, links or mentions) and scrubbed of secrets with no opt-out; the sticky comment is only edited when the bot wrote it |

`bifrost drill` throws 21 hostile pull requests at the gate (code execution, exfiltration, token theft, typosquatted providers, poisoned modules, forged verdicts, secret echo, a "shared module" that is really the runner's home folder) and CI fails unless all 21 are stopped by a named layer. The same check runs without Terraform as a [pre-commit](https://pre-commit.com) hook:

```yaml
- repo: https://github.com/danielguillaumont/bifrost
  rev: v7.0.0
  hooks: [{ id: bifrost-gjallarhorn }, { id: bifrost-leaks }]
```

Pin the Action to a commit SHA in production: tags can be moved, as `trivy-action` and `tj-actions/changed-files` users learned. See [SECURITY.md](SECURITY.md).

## What makes it more than a demo

- **A real IAM policy engine** ([`forseti.py`](src/bifrost/forseti.py)): AWS's evaluation logic (explicit deny, SCPs, resource policies, permissions boundaries, session policies), condition operators with `IfExists`/`ForAllValues`/`ForAnyValue`/`Null`, policy variables, `NotAction`/`NotResource`/`NotPrincipal`. Frigg and Gleipnir are both built on it, and it has its own tests.
- **Attack paths, not just findings** ([`frigg.py`](src/bifrost/frigg.py)): a graph of who can become whom (self-policy, `CreatePolicyVersion`, groups, minting another user's key or password, `AssumeRole`, rewriting trust, `PassRole` to any of 19 services that will run code as the role, taking over a function, instance, stack or agent already running as one, creating identities), searched breadth-first from every real entry point (access keys, OIDC trusts, wildcard trusts, workloads, AI agents) to admin and the crown jewels. Scored 92/92 against an outside catalogue. It reports the **one statement to delete** that breaks the most paths, and diffs paths between `main` and a PR.
- **Guardrails proven before rollout** ([`gleipnir.py`](src/bifrost/gleipnir.py), [`terraform/gleipnir`](terraform/gleipnir)): eight deny-list SCPs and a resource control policy, each checked against AWS's 5,120-character limit, replayed against every CloudTrail record of the run. The answer to "will this SCP break production?" is a number, not a guess.
- **Permission-boundary delegation** ([`iam.tf`](terraform/asgard/iam.tf)): the GitHub OIDC deploy role can create workload roles **only** with the boundary attached, can't touch its own role or the boundary, and can only pass roles to EC2. Frigg proves the pipeline has no path to admin.
- **Measured, not asserted** ([`ragnarok.py`](src/bifrost/ragnarok.py)): attack emulation with ground-truth labels, so every control has a prevention rate, a detection rate, a time-to-detect in steps, and a false-positive count, compared release over release in CI.
- **Detections graded on real attacks** ([`valkyrie.py`](src/bifrost/valkyrie.py)): 36 recordings of real techniques, innocent twins for false positives, and a second library for the number that can't be tuned.
- **A data perimeter** ([`terraform/gleipnir`](terraform/gleipnir), [`network.tf`](terraform/asgard/network.tf)): instance credentials only work through their own VPC's endpoint (`aws:ec2InstanceSourceVPC`), resource policies change only through the pipeline, and a resource control policy keeps the vault's data inside the organization even if a bucket policy is rewritten.
- **A gate that defends itself** ([`gjallarhorn.py`](src/bifrost/gjallarhorn.py), [`drill.py`](src/bifrost/drill.py)): poisoned-pipeline attacks stopped before `terraform plan`, proved by 21 hostile pull requests on every CI run.
- **AI agents as identities** (R7, SCP 08, MUN-16): an agent's role is an entry point anyone who can write it a ticket controls, so the guardrail keys on the agent tag (ABAC, which Forseti and Frigg now evaluate), the detection on its `/agent/` path, and Víðarr cuts it to the reads it really makes.
- **Least privilege with a proof** ([`vidarr.py`](src/bifrost/vidarr.py)): the minimal policy from real CloudTrail use, replayed so it breaks nothing, with the attack paths it closes.
- **Explain any decision** (`bifrost why`): the full evaluation, layer by layer (RCPs, SCPs, resource policy, boundary, session, identity), and the one statement that decided it, from a plan, policy files or a CloudTrail record.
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
| `bifrost ragnarok` | Detonate the seven attack scenarios and score every control layer (`--min-prevented`, `--min-detected`, `--max-false-positives` for CI) |
| `bifrost gate terraform/asgard` | Heimdall on any Terraform folder: rules + attack paths → SARIF |
| `bifrost gate … --base base.json --comment pr.md` | Only what a change adds vs. its base branch, as a PR comment (what the Action runs) |
| `bifrost gate --plan plan.json` | Heimdall on a real `terraform show -json` plan |
| `bifrost paths --plan plan.json` / `--live` | Frigg's attack paths in a plan or a **real** account (`--with-guardrails` to apply the SCPs) |
| `bifrost guardrails cloudtrail/*.json.gz` | Gleipnir: replay a **real** CloudTrail export through the SCPs before rolling them out |
| `bifrost why s3:GetObject <arn> --principal <name> --plan plan.json --guardrails` | Forseti: why is this allowed or denied, layer by layer (`--event record.json` explains a CloudTrail record) |
| `bifrost rightsize <name> --trail cloudtrail/*.json.gz --plan plan.json` | Víðarr: the minimal policy, proved against the identity's real calls (`--live` for a real account) |
| `bifrost gjallarhorn terraform/` | The gate's pre-plan check alone, no Terraform needed (also a pre-commit hook) |
| `bifrost drill --require-all` | Throw 21 hostile pull requests at the gate; fails if any gets through |
| `bifrost einherjar --min-found 92` | Score Frigg against every AWS path in pathfinding.cloud, with near-miss twins for false positives |
| `bifrost valkyrie --min-recognized 36` | Score Muninn against real CloudTrail recordings of attacks, with innocent twins for false positives |
| `bifrost init terraform/prod` | Write a GitHub workflow that gates this repository's Terraform, pinned to a commit SHA |
| `bifrost leaks . --sarif leaks.sarif` | Secret scan of a folder |
| `bifrost muninn ./AWSLogs --network CIDR --ocsf findings.json` | Muninn on a **real** CloudTrail export (files or a folder); alerts as OCSF Detection Findings for Security Lake or a SIEM |
| `bifrost huginn --live` | Huginn on a **real** AWS account (read-only calls, your credentials) |
| `bifrost verify-evidence` | Re-hash the last run's evidence pack |
| `bifrost laws` | List every rule, detection, guardrail and scenario |
| `pytest` | 163 tests, including the full saga |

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
terraform/gleipnir/    eight Service Control Policies, one Resource Control Policy, the Organizations attachments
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
  gjallarhorn.py       the gate's own guard: refuses Terraform that would run code or read files during plan
  drill.py             21 hostile pull requests against the gate
  einherjar.py         Frigg scored against pathfinding.cloud (data/: the vendored catalogue, pinned)
  valkyrie.py          Muninn scored against Stratus Red Team's recordings (data/: vendored, scrubbed, pinned)
  init.py              bifrost init: a pinned Heimdall workflow for any repository
  vidarr.py            least privilege from real use, proved by replay
  huginn.py            posture scan of the live account + drift against Terraform state
  loki.py              the attack, step by step (MITRE ATT&CK)
  muninn.py            34 detections over CloudTrail records + incident correlation + OCSF export
  ragnarok.py          attack scenarios + the predict / prevent / detect scorecard
  thor.py              the response playbook + auto-remediation
  mimir.py             restore from S3 versions with hash verification
  emulator.py          Yggdrasil: local AWS (moto) with IAM enforcement
  ratatoskr.py         the CloudTrail recorder (an HTTP proxy)
  saga.py              the eleven acts
  hlidskjalf.py        the dashboard, the scorecard + postmortem
  brand.py             the logo, the runes, and the Aurora design system (static/aurora.css)
site/                  the website (static, no build step; shares aurora.css with the reports)
scripts/               fixture and benchmark refresh, brand images (banners, social card)
tests/                 unit tests on real plan JSON + the end-to-end saga
.github/workflows/     CI (lint, pip-audit, secrets, tests, gate, image scan, SBOM, provenance), CodeQL, Scorecard, website
docs/DESIGN.md         the design decisions and trade-offs
docs/THREAT_MODEL.md   STRIDE threat model of Asgard, the pipeline, the gate under attack and the repo
docs/BRAND.md          the brand and design system: logo, color, type, runes, rules
SECURITY.md            how to report a vulnerability, and how to use the Action safely
.pre-commit-hooks.yaml Gjallarhorn and the secret scan as pre-commit hooks
```

## Skills it shows

| Job-ad ask | Where |
|---|---|
| AWS IAM in depth: policy evaluation, boundaries, SCPs, OIDC federation, roles over keys | `forseti.py`, `iam.tf`, `terraform/gleipnir/` |
| Attack-path analysis, privilege escalation, CIEM, measured against an outside benchmark | `frigg.py`, `einherjar.py`, `bifrost paths` |
| Securing AI agents: agent identities, prompt-injection blast radius, ABAC guardrails | R7 in `ragnarok.py`, SCP 08, MUN-16 |
| Preventive guardrails at organization scale, safe rollout | `gleipnir.py`, `bifrost guardrails` |
| Data perimeter: SCPs, RCPs, VPC endpoints, instance-credential controls | `terraform/gleipnir/`, `network.tf` |
| Adversary emulation, purple teaming, detection coverage and precision metrics | `ragnarok.py`, the `ragnarok` CI job |
| Developer-facing security tooling (a reusable Action, PR feedback on only the new risk) | `action.yml`, `heimdall.diff` |
| CI/CD security: poisoned pipeline execution, token theft, tag hijacking, comment spoofing | `gjallarhorn.py`, `drill.py`, `SECURITY.md`, zizmor in CI |
| Least privilege and unused-access removal, with evidence | `vidarr.py`, `bifrost rightsize` |
| Explaining access decisions to engineers | `forseti.explain`, `bifrost why` |
| Infrastructure as code (Terraform), drift detection | `terraform/`, Acts 2 and 10 |
| Policy as code, shift-left security in CI/CD | `tyr.py`, `heimdall.py`, the `heimdall` CI job → GitHub code scanning |
| Posture management and compliance (CIS v3.0.0, NIST 800-53, Security Hub, NIST CSF) | `tyr.py`, `compliance.py`, `compliance.md` |
| Logging, detection engineering, MITRE ATT&CK, real-time alerting, OCSF, detections measured on real recordings | `ratatoskr.py`, `muninn.py`, `valkyrie.py`, `detection.tf` |
| Incident response, auto-remediation, blameless postmortems | `thor.py`, `postmortem.md` |
| Secrets management and leak detection | `leaks.py`, the `hygiene` CI job |
| Backup and disaster recovery, RPO / RTO, encryption | `mimir.py`, S3 versioning, KMS |
| Threat modelling | `docs/THREAT_MODEL.md` |
| Software supply chain: SAST, SBOM, image scanning, SLSA provenance, pinned actions | `codeql.yml`, `ci.yml` (`supply-chain` job), `scorecard.yml`, Dependabot |
| Python, testing, GitHub Actions, Docker | `src/`, `tests/`, `.github/workflows/`, `Dockerfile` |
| Communicating security: dashboards, scorecards and a design system shared by every report | `brand.py`, `static/aurora.css`, `site/`, `docs/BRAND.md` |

## License

MIT

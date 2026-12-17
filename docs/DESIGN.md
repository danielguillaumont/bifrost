# Design notes

The decisions behind Bifröst, and what I would do differently in a real company.

## 1. One rulebook, three inputs

Tyr's laws (`tyr.py`) are written **once**, against a small normalized model (`model.py`). Three normalizers feed that model:

| Input | Who uses it | When |
|---|---|---|
| `terraform show -json` plan | Heimdall | Before deploy, in the pull request |
| `terraform show -json` state | Huginn (drift) | What the code says exists |
| Live AWS API (Describe/Get/List) | Huginn | After deploy, on a schedule |

**Why:** if the PR check and the production scanner disagree about what "secure" means, people stop trusting both. One rulebook means a public bucket is caught in the PR (shift-left) *and* caught again if someone makes it public by hand later (ClickOps).

**Plan-time limits:** some values are only known after apply (for example a computed ARN in a policy). Those checks are reported as "not evaluable at plan time" instead of guessed. The Terraform code builds policies from known values (bucket names, account ID) so Heimdall can read almost everything before deploy.

## 2. Gate severity: block on high, warn on medium

Critical and high findings fail the pipeline; medium and low are annotations only. A gate that blocks on everything gets bypassed. Exceptions are **declared in code** (the `access-tier = break-glass` tag), so every exception is reviewed in a PR and visible in git history.

Findings are written as **SARIF**, so GitHub shows them as code-scanning annotations on the exact lines of the PR, with the fix text.

## 3. No stored AWS keys in CI

`iam.tf` creates a GitHub OIDC provider and a deploy role. Its trust policy pins **both** the audience and the `sub` claim (`repo:danielguillaumont/bifrost:ref:refs/heads/main`). Without `sub`, any repository on GitHub could assume the role. That exact mistake is in Loki's PR, and TYR-IAM-03 blocks it.

The deploy role can manage IAM only under the `/service/` and `/asgard/` paths. A hijacked pipeline still can't mint itself an admin user elsewhere.

## 4. Detection: rules on the standard CloudTrail shape

Muninn's rules read only standard CloudTrail fields (`eventName`, `userIdentity`, `sourceIPAddress`, `errorCode`, `requestParameters`). The same code runs on the emulator's trail and on a real CloudTrail export (`bifrost muninn *.json.gz`).

- **Allow-listing the pipeline** needs *both* the Terraform user agent *and* an internal IP. A user agent is easy to fake, so it can't be the only signal (tested in `test_terraform_from_the_internet_is_not_allow_listed`).
- **Correlation:** alerts that share an access key or an external source IP are merged (union-find). Loki used two identities (hodr, then his backdoor user) from one IP, so on-call gets **one incident with a kill chain**, not ten tickets.
- **False positives** are tested too: the pipeline creating users, the app writing 20 objects, and one denied call raise nothing.
- **Real time vs batch:** the three detections that must page someone immediately (admin granted, logging stopped, KMS key deletion) are also deployed as EventBridge rules to an encrypted SNS topic (`detection.tf`). The rest run on the trail in batch, like a SIEM search.

## 5. Response: contain first, prove it, then clean up

Thor follows NIST 800-61: **preserve → contain → repair → verify → eradicate**.

- **Evidence first:** the incident's CloudTrail records are saved and SHA-256 hashed *before* anything changes, so the investigation can show nothing was altered.
- **Containment is an explicit Deny-all policy**, the same idea as AWS's own `AWSCompromisedKeyQuarantineV3`. In IAM an explicit Deny beats every Allow, so it works even though the attacker gave himself admin. Keys are also deactivated.
- **Verification is not optional:** Thor replays every key the attacker had. Containment is only reported when every call comes back `AccessDenied`.
- **Eradication comes after:** the backdoor user and Höðr's hand-made user are deleted only once evidence is saved and containment is proven.
- **KMS:** cancelling a key deletion leaves the key *Disabled*, so Thor re-enables it. Forgetting that step is a classic outage.

## 6. Recovery: versions + a ledger

S3 versioning turns a ransomware overwrite into "a new version on top." Mimir walks the versions newest-first and picks the newest one whose **SHA-256 matches the app's ledger**, not just "the previous version." That matters if the attacker overwrote a file twice. Attacker versions are kept as evidence.

**RPO** is the number of objects that could not be restored (0). **RTO** is measured wall-clock time. A test proves the counterfactual: without versioning, the data is gone (`test_without_versioning_the_data_is_gone`).

## 7. Why an emulator

The whole attack runs as real API calls, with real IAM decisions, safely and for free, on every CI run. The Terraform is unchanged for real AWS: leave `aws_endpoint` null and credentials come from OIDC.

Emulator gaps are handled openly instead of hidden:

- **No CloudTrail recorder:** Ratatoskr, a proxy, writes CloudTrail-format records. It behaves like an organization trail owned by a separate security account, which the attacker's `StopLogging` can't silence. `StopLogging` itself is still logged and detected.
- **`Bool` conditions skipped:** a TLS-only bucket policy became "deny everything." The emulator treats only that guard as satisfied (`_moto_server.py`).
- **Key status not enforced:** moto accepts deactivated keys, which is another reason containment relies on an explicit Deny.

## 8. What I'd add for a real organization

1. **Multi-account (AWS Organizations):** a separate log-archive account for CloudTrail, plus SCPs that deny `cloudtrail:StopLogging`, `kms:ScheduleKeyDeletion` and `iam:CreateUser` outside the pipeline role.
2. **IAM Identity Center for humans:** no IAM users for people at all, which removes the root cause.
3. **Remote state:** S3 backend with locking and KMS encryption instead of local state.
4. **S3 Object Lock** (governance mode) on the vault, so versions can't be deleted either.
5. **Managed detection alongside custom rules:** GuardDuty and Security Hub, with Muninn-style rules for the organization-specific logic (crown-jewel buckets, pipeline allow-lists).
6. **Responder as a Lambda** with its own narrowly scoped role and a permission boundary, instead of break-glass credentials.

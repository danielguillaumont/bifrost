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

The deploy role can manage IAM only under the `/service/` and `/asgard/` paths, and that alone is not enough: a pipeline that can create a role and attach any policy to it can create an admin. So it uses the **permissions-boundary delegation pattern**:

- `iam:CreateRole` and `iam:PutRolePolicy` are allowed only with the condition `iam:PermissionsBoundary = <workload boundary>`. Every role the pipeline makes is capped by the boundary, whatever its own policy says.
- The deploy role is explicitly denied on **its own role** and on **the boundary policy**, and on `iam:DeleteRolePermissionsBoundary` everywhere, so it can't loosen its own fence.
- `iam:PassRole` is allowed only to `ec2.amazonaws.com` (`iam:PassedToService`).

Frigg checks this claim instead of trusting it: on the `main` plan the pipeline has paths to the vault (it deploys it) but **no path to admin**. In a real organization the boundary and the deploy role would live in a security-owned stack, not next to the workload.

**No static keys for workloads either.** The app runs on an EC2 instance role (temporary credentials from the instance metadata service), not an IAM user with an access key. TYR-IAM-05 (CIS 1.18) flags IAM users that look like workloads.

## 4. Detection: rules on the standard CloudTrail shape

Muninn's rules read only standard CloudTrail fields (`eventName`, `userIdentity`, `sourceIPAddress`, `errorCode`, `requestParameters`). The same code runs on the emulator's trail and on a real CloudTrail export (`bifrost muninn *.json.gz`).

- **Allow-listing the pipeline** needs *both* the Terraform user agent *and* an internal IP. A user agent is easy to fake, so it can't be the only signal (tested in `test_terraform_from_the_internet_is_not_allow_listed`).
- **Correlation:** alerts that share an access key or an external source IP are merged (union-find). Loki used two identities (hodr, then his backdoor user) from one IP, so on-call gets **one incident with a kill chain**, not ten tickets.
- **False positives** are tested too: the pipeline creating users, the app writing 20 objects, and one denied call raise nothing.
- **Real time vs batch:** the four detections that must act immediately (admin granted, logging stopped, KMS key deletion, a security group opened to the internet) are also deployed as EventBridge rules to an encrypted SNS topic (`detection.tf`). MUN-09's rule uses EventBridge content filtering on the nested `ipRanges` array, so only `0.0.0.0/0` changes reach the topic. The rest run on the trail in batch, like a SIEM search.

## 5. Response: contain first, prove it, then clean up

Thor follows NIST 800-61: **preserve → contain → repair → verify → eradicate**.

- **Evidence first:** the incident's CloudTrail records are saved and SHA-256 hashed *before* anything changes, so the investigation can show nothing was altered.
- **Containment is an explicit Deny-all policy**, the same idea as AWS's own `AWSCompromisedKeyQuarantineV3`. In IAM an explicit Deny beats every Allow, so it works even though the attacker gave himself admin. Keys are also deactivated.
- **Verification is not optional:** Thor replays every key the attacker had. Containment is only reported when every call comes back `AccessDenied`.
- **Eradication comes after:** the backdoor user and Höðr's hand-made user are deleted only once evidence is saved and containment is proven.
- **KMS:** cancelling a key deletion leaves the key *Disabled*, so Thor re-enables it. Forgetting that step is a classic outage.

- **Auto-remediation only where it is safe:** Thor reverts one thing on its own, an internet-open security group rule on a non-web port (MUN-09). Revoking that one rule is reversible and can't cause data loss. Account takeover gets a human-reviewed playbook instead. Web ports (80/443) never alert: a public load balancer is supposed to have them.

## 6. Recovery: versions + a ledger

S3 versioning turns a ransomware overwrite into "a new version on top." Mimir walks the versions newest-first and picks the newest one whose **SHA-256 matches the app's ledger**, not just "the previous version." That matters if the attacker overwrote a file twice. Attacker versions are kept as evidence.

**RPO** is the number of objects that could not be restored (0). **RTO** is measured wall-clock time. A test proves the counterfactual: without versioning, the data is gone (`test_without_versioning_the_data_is_gone`).

## 7. Forseti: one IAM policy engine for prediction and prevention

Frigg (attack paths) and Gleipnir (guardrail replay) both have to answer "would AWS allow this call?". Rather than two approximations, both use one engine, `forseti.py`, that follows AWS's documented evaluation order:

1. `sts:GetCallerIdentity` is always allowed (nothing can deny it, which is why Gleipnir lets exactly one attack call through).
2. An explicit `Deny` in any policy wins.
3. SCPs must allow (they are a ceiling, never a grant).
4. A resource policy that names the principal directly can grant on its own; an account-root principal only delegates to identity policies.
5. The permissions boundary and session policy must allow.
6. An identity policy must allow.

Conditions follow AWS's logic: AND across operators and keys, OR across values; a missing key is false for positive operators and true for negated ones and `…IfExists`; `ForAllValues` on a missing key is vacuously true. Policy variables such as `${aws:username}` resolve from the request; an unresolved variable never matches. Each rule has a unit test.

**Known limits** (written down so nobody over-trusts it): no permission-set or group expansion, no tag-based ABAC beyond the condition keys you pass, no resource-control policies, no VPC endpoint policies.

## 8. Frigg: attack paths, and why findings aren't enough

Tyr's laws flag `iam:PutUserPolicy on *` as one high finding among many. Frigg explains **why** it matters: it builds a graph where each identity is a node and each edge is something that identity can do to become another (write its own policy, mint another user's key, assume a role, rewrite a trust policy, pass a role to EC2 or Lambda, create a new identity). A breadth-first search from every **entry point** (an access key, an OIDC trust, a `*` trust, a workload) to the sinks (admin, read or write the vault, delete the key, stop the trail) gives the shortest path for each.

- **Severity comes from the entry point and the sink:** any path from an untrusted entry (any GitHub repo, any AWS account) or to admin is critical; a privilege escalation is high; a role doing its job (the pipeline deploying the vault) is info.
- **Choke points:** the policy statement that appears in the most dangerous paths. Deleting it is the highest-value fix. In the saga it is `legacy-ops/SelfServiceFixes`.
- **Break-glass is an exception, not a finding:** Odin's path to admin is by design and is reported as such.
- **PR diffs:** Heimdall runs Frigg on `main` and on the PR and reports only **new** paths, so reviewers see "this change lets any repo on GitHub become admin", not a list of eight rule hits.
- **Bounded identities:** creating or re-policying a role with a required boundary leads to a virtual node limited by the boundary, not to admin.

## 9. Gleipnir: guardrails you can prove before rolling out

SCPs are the strongest preventive control in AWS and the most dangerous to roll out: a bad one breaks production for a whole organization. Gleipnir's answer is to **replay history**: every CloudTrail record of the run becomes an IAM request (action, resource ARN, principal, source IP, region, `ViaAWSService`), evaluated with Forseti as "allowed by identity policy, then filtered by the SCPs". Each guardrail gets two numbers: attack calls it blocks and **legitimate calls it breaks**. The rollout rule is simple: 0 broken.

- **Deny-list on top of `FullAWSAccess`**, not allow-lists. Each SCP has one job, so a break points at one file.
- **Exemptions by principal ARN path** (`role/asgard/bifrost-deploy`, `role/asgard/thor-responder`, `user/break-glass/*`), never by tag, since tags can be changed by whoever has `iam:Tag*`.
- **The network perimeter applies only to IAM users' long-term keys** and skips calls AWS services make for you (`aws:ViaAWSService`). Roles are left alone because their credentials already expire.
- **Size:** every SCP is checked against the 5,120-character quota in a unit test.
- **Service-principal calls are skipped:** SCPs don't apply to service-linked actions, and the trail marks them `AWSService`.

## 10. Compliance as code and the evidence pack

Every CIS AWS Foundations v3.0.0 and NIST 800-53 Rev. 5 control in `compliance.py` lists the evidence that proves it: a law with no findings, a detection that exists, a guardrail proven with 0 broken calls, or a check from the run (no drift, no attack paths, containment verified, restore verified). Controls with no automatable evidence (root MFA) are reported as **manual**, never as passed. CIS numbers were checked against the Security Hub v3.0.0 control list.

Every report of the run is SHA-256 hashed into `manifest.json` with a hash of the whole manifest. `bifrost verify-evidence` recomputes them: an edited report shows up as tampered. That's the chain-of-custody idea from Thor's evidence file, applied to the audit deliverable.

## 11. Why an emulator

The whole attack runs as real API calls, with real IAM decisions, safely and for free, on every CI run. The Terraform is unchanged for real AWS: leave `aws_endpoint` null and credentials come from OIDC.

Emulator gaps are handled openly instead of hidden:

- **No CloudTrail recorder:** Ratatoskr, a proxy, writes CloudTrail-format records. It behaves like an organization trail owned by a separate security account, which the attacker's `StopLogging` can't silence. `StopLogging` itself is still logged and detected.
- **`Bool` conditions skipped:** a TLS-only bucket policy became "deny everything." The emulator treats only that guard as satisfied (`_moto_server.py`).
- **Key status not enforced:** moto accepts deactivated keys, which is another reason containment relies on an explicit Deny.
- **Service principals in trust policies crashed moto's trust check;** the patch matches them against a stand-in principal at path `/aws-service/` that plays EC2's metadata service. Its calls are logged as `AWSService`, like the real thing.
- **No user permission boundaries:** moto drops them, one more reason the app moved to a role.
- **Tags inside `CreateBucket`** (sent by AWS provider v6) are ignored by moto; the patch applies them.

## 12. What I'd add for a real organization

1. **Multi-account (AWS Organizations):** a separate log-archive account for CloudTrail, the Gleipnir SCPs attached to the workload OU (`terraform/gleipnir`), and resource control policies for the data perimeter.
2. **IAM Identity Center for humans:** no IAM users for people at all, which removes the root cause.
3. **Remote state:** S3 backend with locking and KMS encryption instead of local state.
4. **S3 Object Lock** (governance mode) on the vault, so versions can't be deleted either.
5. **Managed detection alongside custom rules:** GuardDuty and Security Hub, with Muninn-style rules for the organization-specific logic (crown-jewel buckets, pipeline allow-lists).
6. **Responder as a Lambda** (`role/asgard/thor-responder`, already exempted in the IAM guardrail) with its own narrowly scoped role, instead of break-glass credentials.
7. **Frigg on a schedule against the real account** (`bifrost paths --live`), with a 7-day SLA on critical paths.

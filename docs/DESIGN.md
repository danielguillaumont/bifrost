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
- **Real time vs batch:** the four detections that must act immediately (admin granted, logging stopped, KMS key deletion, a security group opened to the internet) are also deployed as EventBridge rules to an encrypted SNS topic (`detection.tf`). Since then the count has grown to eleven. MUN-09's rule uses EventBridge content filtering, so only changes open to a `/0` reach the topic, in each of the three shapes CloudTrail records them (§21). The rest run on the trail in batch, like a SIEM search.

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
- **The network perimeter applies only to IAM users' long-term keys** and skips calls AWS services make for you (`aws:ViaAWSService`). Role credentials get their own perimeter (guardrail 06, below), because "they expire" isn't enough: stolen instance keys work for hours.
- **Instance credentials stay in their VPC (06).** Every request signed with EC2 role credentials carries `ec2:SourceInstanceARN` and `aws:ec2InstanceSourceVPC`; the SCP denies the request unless it arrives through a VPC endpoint of that same VPC (`aws:SourceVpc`). The app reaches S3 through a gateway endpoint (`network.tf`), so it keeps working, and keys taken through SSRF are useless off the instance. The trade-off: every AWS service the app calls needs a VPC endpoint, which Ragnarök's benign traffic checks.
- **Resource policies only through the pipeline (07).** Bucket policies, ACLs and public access blocks decide who from *outside* gets in, so only the pipeline and break-glass may change them.
- **A resource control policy for what SCPs can't reach.** An SCP binds identities in the organization; a rewritten bucket policy hands data to identities that aren't. The RCP (`terraform/gleipnir/rcp/`) binds the resource: the vault and its key only answer to principals whose `aws:PrincipalOrgID` matches the resource's own organization (`${aws:ResourceOrgID}`, so the file has no hard-coded org id). Forseti evaluates RCPs as a resource-side ceiling, and Frigg uses it on its "outside account" node.
- **Size:** every SCP is checked against the 5,120-character quota in a unit test.
- **Service-principal calls are skipped:** SCPs don't apply to service-linked actions, and the trail marks them `AWSService`.

## 10. Ragnarök: measure the controls, don't assert them

Frigg, Gleipnir and Muninn each make a claim. Ragnarök (`ragnarok.py`, `bifrost ragnarok`) tests them the way Stratus Red Team or Atomic Red Team would, as a regression suite: a fresh Asgard, six planted weaknesses, six attack scenarios (leaked key self-escalation, stolen instance credentials, a bucket-policy backdoor, a trust-policy hijack, alert blinding, a helpdesk minting a key for the admin), each detonated from its **own source IP** between benign traffic (the app, the pipeline re-applying a trust policy and a bucket policy, the posture scanner, an engineer on the VPN).

- **Ground truth by construction.** Every CloudTrail record is labelled attack (and which step) or benign, so precision is measurable: an alert that touches no attack record is a false positive, and a benign call any guardrail would deny is a break.
- **Four scores per scenario:** predict (Frigg had a critical/high path from the foothold to the objective, taken *after* the weaknesses are planted and *before* the attack), prevent (the first SCP-denied step is at or before the objective), detect (which step first raises an alert, and whether it is before the objective), and whether a real-time rule would have paged.
- **The same trail, two control sets.** The v3.0 baseline (9 detections, 5 SCPs, the v3 Frigg rules) and the current set are scored on one recording, so the difference is the measured value of the new controls, not a claim.
- **It found real problems, not just gaps.** Besides the missing detections and guardrails, the first run showed the new IAM-event forwarder in `us-east-1` would be broken by the data-residency SCP (fixed with a scoped carve-out), and that Forseti let an identity policy alone assume a role whose trust policy didn't name the caller (fixed: a trust policy is mandatory).
- **CI gate:** the `ragnarok` job fails if any scenario the v3.0 controls caught stops being caught, if fewer than all six are prevented or detected, on any false positive, or on any broken benign call.

Limits: the scenarios are written by the same person as the detections (the usual bias of an in-house purple team), the emulator can't do cross-account or anonymous reads (so R3's objective is the policy change itself), and a scenario only proves the controls catch *that* variant.

## 11. Compliance as code and the evidence pack

Every CIS AWS Foundations v3.0.0 and NIST 800-53 Rev. 5 control in `compliance.py` lists the evidence that proves it: a law with no findings, a detection that exists, a guardrail proven with 0 broken calls, or a check from the run (no drift, no attack paths, containment verified, restore verified). Controls with no automatable evidence (root MFA) are reported as **manual**, never as passed. CIS numbers were checked against the Security Hub v3.0.0 control list.

Every report of the run is SHA-256 hashed into `manifest.json` with a hash of the whole manifest. `bifrost verify-evidence` recomputes them: an edited report shows up as tampered. That's the chain-of-custody idea from Thor's evidence file, applied to the audit deliverable.

## 12. Why an emulator

The whole attack runs as real API calls, with real IAM decisions, safely and for free, on every CI run. The Terraform is unchanged for real AWS: leave `aws_endpoint` null and credentials come from OIDC.

Emulator gaps are handled openly instead of hidden:

- **No CloudTrail recorder:** Ratatoskr, a proxy, writes CloudTrail-format records. It behaves like an organization trail owned by a separate security account, which the attacker's `StopLogging` can't silence. `StopLogging` itself is still logged and detected.
- **`Bool` conditions skipped:** a TLS-only bucket policy became "deny everything." The emulator treats only that guard as satisfied (`_moto_server.py`).
- **Key status not enforced:** moto accepts deactivated keys, which is another reason containment relies on an explicit Deny.
- **Service principals in trust policies crashed moto's trust check;** the patch matches them against a stand-in principal at path `/aws-service/` that plays EC2's metadata service. Its calls are logged as `AWSService`, like the real thing.
- **No user permission boundaries:** moto drops them, one more reason the app moved to a role.
- **Tags inside `CreateBucket`** (sent by AWS provider v6) are ignored by moto; the patch applies them.
- **Trust statements that don't name the caller** were treated by moto as an explicit Deny, so a trust policy with a service *and* a user only worked for the first. On AWS such a statement simply doesn't apply; the patch makes it neutral.
- **IAM actions are authorized against `*`** rather than the target user's ARN, so the scenarios' sloppy IAM permissions use `Resource: *` (common in real accounts anyway).

## 13. What I'd add for a real organization

1. **Multi-account (AWS Organizations):** a separate log-archive account for CloudTrail, the Gleipnir SCPs attached to the workload OU (`terraform/gleipnir`), and resource control policies for the data perimeter.
2. **IAM Identity Center for humans:** no IAM users for people at all, which removes the root cause.
3. **Remote state:** S3 backend with locking and KMS encryption instead of local state.
4. **S3 Object Lock** (governance mode) on the vault, so versions can't be deleted either.
5. **Managed detection alongside custom rules:** GuardDuty and Security Hub, with Muninn-style rules for the organization-specific logic (crown-jewel buckets, pipeline allow-lists).
6. **Responder as a Lambda** (`role/asgard/thor-responder`, already exempted in the IAM guardrail) with its own narrowly scoped role, instead of break-glass credentials.
7. **Frigg on a schedule against the real account** (`bifrost paths --live`), with a 7-day SLA on critical paths.
8. **Ragnarök against a real sandbox account** on a schedule, with the scenarios run by a separate red-team role, and new scenarios added for every incident and every new detection.
9. **Interface VPC endpoints** for every service the workloads call (STS, KMS, SSM), so guardrail 06 can be applied to all instance roles.

## 14. One design system for every surface

Security results only help if people read them, so the reports are designed, not just generated. The website, the incident dashboard and the Ragnarök scorecard share one token file (`src/bifrost/static/aurora.css`), and a test fails if the site's copy drifts. Decisions that matter for security tooling in particular:

- **Status is never color alone.** Every severity pill carries a word and a shape (◆ critical, ■ high, ● the rest), so findings survive color blindness, grayscale printing and screenshots in tickets.
- **The brand colors never encode data.** The aurora spectrum appears only in the logo and headlines; findings use a separate status palette, so a pink logo never reads as "critical".
- **Contrast is tested, not eyeballed.** A test computes WCAG ratios for every text and status token against every surface (all at least 4.5 : 1).
- **Reports stay single files.** CSS is inlined and the web fonts are optional, so a dashboard can be attached to an incident ticket or opened offline and still look right.

The full guide, with the logo, palette, type and runes, is in [BRAND.md](BRAND.md).

## 15. Gjallarhorn: the gate is part of the attack surface

A gate that plans pull-request Terraform executes the pull request. Providers are binaries, `data "external"` runs a program, `data "http"` makes a request, `file()` reads anything the runner can, and `init` downloads modules: all before a human approves. That is poisoned pipeline execution, and it turns the security tool into the way in.

**Static first, then defense in depth.** Gjallarhorn reads the raw text of every `.tf` and `.tf.json` before `init`, so nothing has run yet when it refuses. Regex over HCL can be evaded in ways a parser wouldn't be, so every law also has a second layer that doesn't depend on the text: the CLI config can only install allow-listed providers whatever the source says; the plan's environment has nothing worth stealing; the token is gone from `.git/config`; downloaded modules are inspected again before `plan`.

**Fail closed, explain why.** A refused change gets a full report (score 0, every GJ finding with file and line, SARIF), not an error, because the author needs to know what to change.

**One idiom allowed.** `file()` with a computed path is refused, except `file("${path.module}/dir/${each.value}")` when `for_each` is a `fileset()` in the module. That is how Gleipnir loads its SCPs; refusing it would push users to turn the check off.

**Proved by a drill.** Each attack in the threat model is a case in `bifrost drill` that must be stopped by a *named* layer. CI fails if any gets through, or if any is skipped. The drill found a real bug on its first run: Markdown escaping turned `ghs_` into `ghs\_`, which hid tokens from the redactor. Scrubbing now runs before escaping.

## 16. Víðarr: least privilege from evidence

"Remove unused permissions" is advice everyone gives and few follow, because nobody can say what will break. Víðarr makes it a proof: build the policy from allowed CloudTrail calls only (an AccessDenied isn't a permission the identity needed), group objects under one prefix into one grant, replay every legitimate call through Forseti against the new policy and require zero breaks, then re-walk Frigg's graph to show which attack paths close. An identity with no use at all gets "disable it", the honest answer.

In Ragnarök the policy is built from the benign half of the recording only, so the attack can't teach Víðarr what to allow. The weakness is the window: a quarterly job looks unused in a week of logs. In production, rightsize from 90 days and keep the result behind the gate's review.

## 17. Explaining decisions, and speaking OCSF

`bifrost why` uses the same `evaluate()` as everything else and then walks every layer in AWS's order to show what matched where. The decision and the explanation can't disagree, because the decision comes from the same function. Muninn's alerts export as OCSF Detection Findings (class 2004), the schema AWS Security Lake and most SIEMs ingest, so the detections can leave the demo.

## 18. Einherjar: graded on someone else's answer key

Ragnarök's scenarios, Frigg's tests and Frigg itself share an author, so a score of 6/6 says little about the paths that author never thought of. Einherjar takes the other side's list: every AWS path in Datadog's pathfinding.cloud catalogue, vendored at a pinned commit (Apache-2.0, with its NOTICE) so a catalogue change is a reviewed diff, not a surprise in CI.

**The builder reads the catalogue; Frigg never does.** v5's misses were the to-do list for this release, so 92/92 means the known catalogue is covered, not that every possible path is. For each entry Einherjar builds the smallest account the entry describes: an attacker holding exactly the listed permissions on `*`, and the prerequisites as resources (an admin role trusting the service the entry names, read from its own text with a regex rather than from Frigg's tables; a workload already running as admin; a group; a user with both key slots full). Frigg's techniques are its own tables, written from AWS's documentation: 19 services a role can be passed to, each with the sets of actions that make it run code, and 15 kinds of running workload with the actions that take one over. A miss is therefore a gap in Frigg, not a typo in a shared table.

**False positives count as much as finds.** A tool that flags everything scores 92/92. So every path also gets near-miss twins that must not be flagged: each required permission removed (skipped when the rest still holds another catalogue path, where flagging would be right), the same permission denied by an SCP, `iam:PassRole` limited by `iam:PassedToService` to another service, and the admin role trusting a different service. 366 twins, 0 flagged. The public comparison of these tools I could find measured recall only.

**Least-privilege grants too.** A new function or job has no ARN until it exists, so a policy scoped to `function:app-*` used to look like "no permission". Frigg now asks whether the attacker could create something with a name the grant allows, in its own account. Without that, scoped grants found 46 of 92.

**What it found.** v5's Frigg found 19 of 92. It modelled PassRole to EC2 and Lambda only, and checked every PassRole against `ec2.amazonaws.com` whatever service the role was going to. The fixes are the two tables, groups, the two-key limit, console passwords only where none exists, and `CreatePolicyVersion` on a policy another identity holds. Ragnarök keeps the v5 ruleset (`rules="v4"`) so its v5.0 column scores the engine that shipped.

**The limit.** Generated accounts test the analysis, not exploitation: a path that works on paper but fails on a real service quirk would still score. That is what the catalogue's own labs, deployed to a real sandbox account, are for.

## 19. AI agents are identities with untrusted input

An AI agent's role is an entry point controlled by whoever can put text in front of the agent: a support ticket, a web page, a file. R7 is that case: a support agent with `s3:*Object` on the records it looks up, steered by a ticket into deleting them, from inside the network with its own valid credentials. Nothing v5 had saw it: no new IP, no stolen key, no IAM change.

The controls follow the identity, not the attack. **SCP 08** denies destructive data, logging, key and IAM actions to any principal tagged `workload-type=ai-agent`: ABAC, so it covers every future agent without naming one, and it denies `iam:*` so the agent can't untag itself. Forseti and Frigg evaluate `aws:PrincipalTag/*` from the inventory, and Gleipnir's replay looks the tags up because CloudTrail doesn't record them. **MUN-16** pages on a destructive call by a role under `/agent/`, the path CloudTrail does show, so tag and path mark the same identities two ways. **Frigg** labels a service-trusted agent role as an entry anyone can prompt, and rates its destructive reach high where an ordinary workload's would be by design. **Víðarr** cuts it to the `GetObject` calls it really makes, which alone stops the attack.

The agent's role has no boundary, which also widened R4: the contractor who can rewrite trust policies can now take the agent's role too. Ragnarök shows that path instead of hiding it.

## 20. Shared modules, and `bifrost init`

Real repositories call `../../modules/x`. The gate now follows local module calls, recursively, and stages each module at its repository-relative path so the relative source still resolves in the copy. Each one is inspected like the folder itself. A source that resolves outside the repository is refused (GJ-08): the gate copies what modules point at, and `../../../../home/runner` would copy the runner's home into the plan. The repository root is found by looking for `.git`, not by running `git` inside an untrusted checkout.

New attack paths are also drawn as a Mermaid diagram in the comment. Mermaid has its own injection surface (`click` statements, quotes, the code fence), so every label is reduced to letters, digits and a few punctuation marks after secrets are scrubbed.

`bifrost init` writes the workflow the README describes, with the Action pinned to the release's commit (looked up from the tag's `^{}` line, since an annotated tag's own SHA is not the commit), `permissions: {}` at the top, and `persist-credentials: false`. The paths it writes are validated, because they land in YAML.

## 21. Valkyrie: detections against real recordings

Einherjar asked whether Frigg only passes tests its author wrote. The same question for Muninn has a harder version: its detections had only ever seen records written by Ratatoskr, this project's own recorder. A wrong idea about what CloudTrail looks like would be wrong in both, and every test would pass.

**Someone else's logs.** Stratus Red Team publishes what CloudTrail recorded when each technique ran against a real AWS account. The 311 records for 36 techniques are vendored at a pinned commit, cut to the fields a detection can read, and scrubbed of the operator's name, keys and tokens. Before scoring, `plain()` removes the tool's user agent and the "stratus-red-team" in resource names, so a detection can't pass by recognizing the tool.

**What counts as recognized.** 32 of the 36 recordings raised *some* alert in v6, and for 24 of them it was only MUN-14, "a new key used from the internet". That is true of every recording and says nothing about which attack it is. So each recording is paired with a control: the same key, address and times making harmless calls. A detection that also fires on the control earns nothing. That took v6 from a flattering 32 to an honest 8.

**Twins.** 69 innocent variants, at least one per technique: the pipeline makes the call, the share stays inside the account, the volume is one instead of fifty. None may be flagged. They are written by hand, by the author of the detections, which is their limit.

**The number that can't be tuned.** 28 misses became the to-do list, so 36/36 was always going to be the end of it. To know how much of that carries over, the detections were frozen (by file hash) and scored on Splunk's attack_data, which nobody had opened. The selection rule was fixed first: one native CloudTrail file per AWS folder. Some of those files are a whole day's log with one attack in it, and the first count, 24 of 54, included alerts on unrelated lines. Requiring the alert to include the call the recording is about gives **20 of 54, against 13 for v6**. Then the misses were read, the ones worth an alert were fixed, and the current number (33) is reported beside the first look, never instead of it. `valkyrie-unseen.json` keeps both.

**What real records broke.** Each of these passed every test before:

- EC2 prefixes its denials (`Client.UnauthorizedOperation`), so the denied-burst detection never counted them.
- `AuthorizeSecurityGroupIngress` with a single rule puts `cidrIp` at the top level, not under `ipPermissions`. Muninn missed it, and so did the EventBridge rule in `detection.tf`, which would have stayed silent in production.
- `208.236.235.254/0` is a valid way to write "everyone".
- Lambda's event names carry an API version (`AddPermission20150331v2`), header values arrive as lists, and policy documents are sometimes strings.
- Alerts were linked into one incident by source address even when that address was an AWS service's name, which would have merged strangers' incidents.
- The repo's own secret scanner took the ARN of a secret for the secret.

**Anyone's trail.** `Site` holds what Muninn can't read from a log: which networks, accounts and deploy roles are yours. Naming the pipeline by ARN replaces the default "Terraform's user agent from inside the network", because a user agent is whatever the caller types. When nothing in a trail came from inside, "first used from the internet" is true of every key, so MUN-14 is skipped and the report says so; a detection that flags everyone teaches people to ignore it.

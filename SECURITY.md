# Security policy

Bifröst is a security tool, and its gate plans Terraform from pull requests, so bugs in it can matter to the people who use it.

## Report a vulnerability

Please don't open a public issue. Use **[Report a vulnerability](https://github.com/danielguillaumont/bifrost/security/advisories/new)** on the Security tab, which reaches the maintainer privately.

Useful to include: the version or commit, what an attacker needs (for example "can open a pull request"), and a minimal Terraform folder or command that shows it.

You can expect an answer within 5 working days, and a fix or a plan within 30 days. Once a fix is released, you'll be credited in the advisory unless you'd rather not be.

## What is in scope

- **The Heimdall gate and the GitHub Action**: anything that lets a pull request run code, read files or secrets, or change the verdict. The [drill](docs/THREAT_MODEL.md#the-gate-under-attack) lists the attacks it already stops; a new one is exactly what we want to hear about.
- **Forseti, Gleipnir and Víðarr**: a policy decision that differs from AWS in a way that would let a guardrail or a rightsized policy pass when AWS would deny, or the other way round.
- **The secret scanner and the output scrubber**: a token or key that gets through.

Out of scope: the deliberately weak `terraform/loki-pr` folder and the planted weaknesses in Ragnarök's scenarios. They are the test targets.

## Using the Action safely

- Pin it to a full commit SHA, not a tag: `uses: danielguillaumont/bifrost@0ed11e0f5720bf42c9b59820bef0536fa55b10aa # v6.0.0`. This repository protects its release tags and its releases are immutable, but a SHA is safe even where neither is true.
- Run it on `pull_request`, never `pull_request_target`, and give the job only `contents: read`, `pull-requests: write` and (for SARIF) `security-events: write`.
- Leave `scrub-git-credentials` on, and add providers to `allow-providers` only when you trust them as much as you trust the code in your default branch.

## Supported versions

Only the latest release gets fixes.

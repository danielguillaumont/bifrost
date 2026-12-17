# ---------------------------------------------------------------------------
# Gleipnir: the fetter the dwarves made to bind Fenrir, thin as silk and
# impossible to break. These are AWS Organizations service control policies
# (SCPs): guardrails that bind EVERY identity in the account, even one that
# has given itself AdministratorAccess. An SCP never grants anything; it only
# sets the ceiling.
#
# Deny-list strategy: AWS's default FullAWSAccess SCP stays attached, and each
# file in scp/ removes one dangerous capability. Before rollout, Gleipnir
# replays the account's real CloudTrail history through these policies
# (`bifrost guardrails`) to prove two things:
#   1. how much of an attack each guardrail would have stopped, and
#   2. that no legitimate call would have broken.
#
# Apply from the organization's management account (or a delegated admin).
# ---------------------------------------------------------------------------
locals {
  scps = { for f in fileset("${path.module}/scp", "*.json") : trimsuffix(f, ".json") => f }
}

resource "aws_organizations_policy" "gleipnir" {
  for_each    = local.scps
  name        = "gleipnir-${each.key}"
  description = "Gleipnir guardrail ${each.key} (bifrost)"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/scp/${each.value}")

  tags = { owner = "security-team", cost-center = "cc-1042", managed-by = "terraform" }
}

resource "aws_organizations_policy_attachment" "gleipnir" {
  for_each  = local.scps
  policy_id = aws_organizations_policy.gleipnir[each.key].id
  target_id = var.target_id
}

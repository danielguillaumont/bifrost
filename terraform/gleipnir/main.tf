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
  rcps = { for f in fileset("${path.module}/rcp", "*.json") : trimsuffix(f, ".json") => f }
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

# ---------------------------------------------------------------------------
# Resource control policies: the other half of the data perimeter. An SCP only
# binds identities in the organization, so it can't stop a bucket policy that
# someone rewrote to trust an outside account. An RCP binds the RESOURCE: no
# matter what its own policy says, the vault and its key only answer to
# identities from this organization (AWS services acting for us excepted).
# ---------------------------------------------------------------------------
resource "aws_organizations_policy" "gleipnir_rcp" {
  for_each    = local.rcps
  name        = "gleipnir-rcp-${each.key}"
  description = "Gleipnir resource guardrail ${each.key} (bifrost)"
  type        = "RESOURCE_CONTROL_POLICY"
  content     = file("${path.module}/rcp/${each.value}")

  tags = { owner = "security-team", cost-center = "cc-1042", managed-by = "terraform" }
}

resource "aws_organizations_policy_attachment" "gleipnir_rcp" {
  for_each  = local.rcps
  policy_id = aws_organizations_policy.gleipnir_rcp[each.key].id
  target_id = var.target_id
}

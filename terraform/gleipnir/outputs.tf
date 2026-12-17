output "policy_ids" {
  description = "SCP ids, by guardrail name."
  value       = { for k, p in aws_organizations_policy.gleipnir : k => p.id }
}

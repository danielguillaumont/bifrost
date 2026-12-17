output "vault_bucket" {
  value = aws_s3_bucket.vault.id
}

output "logs_bucket" {
  value = aws_s3_bucket.logs.id
}

output "trail_name" {
  value = aws_cloudtrail.asgard.name
}

output "kms_key_id" {
  value = aws_kms_key.asgard.key_id
}

output "admin_security_group_id" {
  value = aws_security_group.admin.id
}

output "app_role_arn" {
  value = aws_iam_role.freyr_app.arn
}

output "workload_boundary_arn" {
  value = aws_iam_policy.workload_boundary.arn
}

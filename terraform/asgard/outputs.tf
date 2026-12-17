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

output "app_access_key_id" {
  value = aws_iam_access_key.freyr_app.id
}

output "app_secret_access_key" {
  value     = aws_iam_access_key.freyr_app.secret
  sensitive = true
}

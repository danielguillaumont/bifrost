# Policies are built from values Terraform knows at plan time (bucket names,
# account id) instead of computed ARNs, so Heimdall can read every policy in
# the plan before anything is deployed.
locals {
  vault_arn = "arn:aws:s3:::${aws_s3_bucket.vault.bucket}"
  logs_arn  = "arn:aws:s3:::${aws_s3_bucket.logs.bucket}"
}

# ---------------------------------------------------------------------------
# Baldr's vault: the crown-jewel bucket (synthetic customer records).
# Every control here is one of Tyr's laws, checked by Heimdall before deploy
# and by Huginn after deploy.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "vault" {
  bucket = "asgard-baldr-vault"

  tags = {
    Name                = "baldr-vault"
    data-classification = "confidential"
  }
}

resource "aws_s3_bucket_public_access_block" "vault" {
  bucket                  = aws_s3_bucket.vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true # Security Hub S3.8
}

resource "aws_s3_bucket_versioning" "vault" {
  bucket = aws_s3_bucket.vault.id
  versioning_configuration {
    status = "Enabled" # S3.14 - this is what lets Mimir undo ransomware
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault" {
  bucket = aws_s3_bucket.vault.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms" # S3.17
      kms_master_key_id = aws_kms_key.asgard.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "vault" {
  bucket = aws_s3_bucket.vault.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport" # S3.5
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.vault_arn, "${local.vault_arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.vault]
}

# ---------------------------------------------------------------------------
# Ratatoskr's nest: where the audit trail and VPC flow logs land.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "logs" {
  bucket        = "asgard-ratatoskr-logs"
  force_destroy = true

  tags = {
    Name                = "ratatoskr-logs"
    data-classification = "internal"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.asgard.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.logs_arn, "${local.logs_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.logs_arn
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.logs_arn}/AWSLogs/${local.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
      {
        Sid       = "FlowLogsWrite"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.logs_arn}/AWSLogs/${local.account_id}/*"
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.logs]
}

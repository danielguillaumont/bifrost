data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# One customer-managed key protects the crown jewels (Baldr's vault), the audit
# trail and the alert topic.
resource "aws_kms_key" "asgard" {
  description             = "Asgard data key: vault objects, CloudTrail logs, security alerts"
  enable_key_rotation     = true # Security Hub KMS.4
  deletion_window_in_days = 30   # longest window = most time to notice a malicious ScheduleKeyDeletion (KMS.3)

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudTrailEncryptLogs"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          StringLike = {
            "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${local.account_id}:trail/*"
          }
        }
      },
      {
        Sid       = "EventBridgeToEncryptedTopic"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
      }
    ]
  })

  tags = {
    Name                = "asgard-key"
    data-classification = "confidential"
  }
}

resource "aws_kms_alias" "asgard" {
  name          = "alias/asgard"
  target_key_id = aws_kms_key.asgard.key_id
}

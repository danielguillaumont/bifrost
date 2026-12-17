# The audit trail: every API call in Asgard is written down.
# Muninn's detections read exactly this record format.
resource "aws_cloudtrail" "asgard" {
  name                          = "asgard-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  is_multi_region_trail         = true                   # CloudTrail.1
  include_global_service_events = true                   # IAM and STS events are global
  enable_log_file_validation    = true                   # CloudTrail.4 - tamper-evident digests
  kms_key_id                    = aws_kms_key.asgard.arn # CloudTrail.2

  # Management events for everything, plus object-level (data) events for the
  # crown-jewel bucket: without these, GetObject exfiltration is invisible.
  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${local.vault_arn}/"]
    }
  }

  tags = {
    Name                = "asgard-trail"
    data-classification = "internal"
  }

  depends_on = [aws_s3_bucket_policy.logs]
}

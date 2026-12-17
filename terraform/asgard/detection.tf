# ---------------------------------------------------------------------------
# Real-time detection: the most urgent Muninn detections, deployed as
# EventBridge rules on CloudTrail events. A match is published to
# Gjallarhorn, the horn Heimdall blows when Asgard is attacked (an SNS topic
# that on-call subscribes to: email, Slack, PagerDuty).
#
# EventBridge patterns are a coarse first filter (event source + name).
# The full logic (e.g. "is this policy actually admin?") lives in
# src/bifrost/muninn.py, which in production runs as the topic's Lambda.
# ---------------------------------------------------------------------------
locals {
  realtime_detections = {
    "mun-03-admin-granted" = {
      title  = "MUN-03 Identity granted administrator permissions (T1098.003)"
      source = "aws.iam"
      names  = ["PutUserPolicy", "PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy"]
      filter = "{}"
    }
    "mun-04-logging-tampered" = {
      title  = "MUN-04 Audit logging stopped or changed (T1562.008)"
      source = "aws.cloudtrail"
      names  = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
      filter = "{}"
    }
    "mun-08-kms-destroy" = {
      title  = "MUN-08 KMS key scheduled for deletion or disabled (T1485)"
      source = "aws.kms"
      names  = ["ScheduleKeyDeletion", "DisableKey"]
      filter = "{}"
    }
    "mun-09-sg-opened" = {
      title  = "MUN-09 Security group opened to the internet (T1562.007)"
      source = "aws.ec2"
      names  = ["AuthorizeSecurityGroupIngress"]
      # content filter: only rules open to the whole internet (EventBridge matches any array element)
      filter = jsonencode({
        requestParameters = { ipPermissions = { items = { ipRanges = { items = { cidrIp = ["0.0.0.0/0"] } } } } }
      })
    }
  }
}

resource "aws_sns_topic" "gjallarhorn" {
  name              = "gjallarhorn-security-alerts"
  kms_master_key_id = aws_kms_key.asgard.id # alerts can contain sensitive details

  tags = { Name = "gjallarhorn" }
}

resource "aws_sns_topic_policy" "gjallarhorn" {
  arn = aws_sns_topic.gjallarhorn.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "EventBridgePublish"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.gjallarhorn.arn
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
}

resource "aws_cloudwatch_event_rule" "muninn" {
  for_each    = local.realtime_detections
  name        = "muninn-${each.key}"
  description = each.value.title

  event_pattern = jsonencode({
    source        = [each.value.source]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = merge({ eventName = each.value.names }, jsondecode(each.value.filter))
  })

  tags = { Name = "muninn-${each.key}" }
}

resource "aws_cloudwatch_event_target" "muninn" {
  for_each = local.realtime_detections
  rule     = aws_cloudwatch_event_rule.muninn[each.key].name
  arn      = aws_sns_topic.gjallarhorn.arn
}

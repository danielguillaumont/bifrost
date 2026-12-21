# ---------------------------------------------------------------------------
# Real-time detection: the most urgent Muninn detections, deployed as
# EventBridge rules on CloudTrail events. A match is published to
# Gjallarhorn, the horn Heimdall blows when Asgard is attacked (an SNS topic
# that on-call subscribes to: email, Slack, PagerDuty).
#
# EventBridge patterns are a coarse first filter (event source + name).
# IAM is a global service: AWS delivers its CloudTrail events to EventBridge in
# us-east-1 only, so a rule for aws.iam in ca-central-1 alone would never fire.
# A us-east-1 rule forwards them to this region's default bus (bottom of file).
# The full logic (e.g. "is this policy actually admin?") lives in
# src/bifrost/muninn.py, which in production runs as the topic's Lambda.
# ---------------------------------------------------------------------------
locals {
  realtime_detections = {
    "mun-03-admin-granted" = {
      title   = "MUN-03 Identity granted administrator permissions (T1098.003)"
      sources = ["aws.iam"]
      names   = ["PutUserPolicy", "PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy"]
      filter  = "{}"
    }
    "mun-04-logging-tampered" = {
      title   = "MUN-04 Audit logging stopped or changed (T1562.008)"
      sources = ["aws.cloudtrail"]
      names   = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
      filter  = "{}"
    }
    "mun-08-kms-destroy" = {
      title   = "MUN-08 KMS key scheduled for deletion or disabled (T1485)"
      sources = ["aws.kms"]
      names   = ["ScheduleKeyDeletion", "DisableKey"]
      filter  = "{}"
    }
    "mun-11-bucket-exposed" = {
      title   = "MUN-11 Bucket exposed outside the account (T1537)"
      sources = ["aws.s3"]
      names   = ["PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]
      filter  = "{}"
    }
    "mun-12-trust-changed" = {
      title   = "MUN-12 Role trust policy changed outside the pipeline (T1098)"
      sources = ["aws.iam"]
      names   = ["UpdateAssumeRolePolicy"]
      filter  = "{}"
    }
    "mun-13-alerting-tampered" = {
      title   = "MUN-13 Security alerting disabled or rerouted (T1562.001)"
      sources = ["aws.events", "aws.sns"]
      names   = ["DisableRule", "DeleteRule", "RemoveTargets", "PutRule", "DeleteTopic", "Unsubscribe"]
      filter  = "{}"
    }
    "mun-16-agent-destructive" = {
      title   = "MUN-16 AI agent made a destructive or permission-changing call (T1485)"
      sources = ["aws.s3", "aws.iam", "aws.kms", "aws.cloudtrail", "aws.events", "aws.ec2"]
      names = ["DeleteObject", "DeleteObjects", "DeleteBucket", "PutBucketPolicy", "PutBucketVersioning",
        "PutBucketLifecycle", "PutRolePolicy", "AttachRolePolicy", "PutUserPolicy", "AttachUserPolicy",
        "CreateAccessKey", "CreateUser", "UpdateAssumeRolePolicy", "TagRole", "UntagRole", "ScheduleKeyDeletion",
      "DisableKey", "StopLogging", "PutEventSelectors", "DisableRule", "RemoveTargets", "AuthorizeSecurityGroupIngress"]
      # content filter: only calls signed by a role under the /agent/ path (CloudTrail has no principal tags)
      filter = jsonencode({
        userIdentity = { sessionContext = { sessionIssuer = { arn = [{ prefix = "arn:aws:iam::${local.account_id}:role/agent/" }] } } }
      })
    }
    "mun-09-sg-opened" = {
      title   = "MUN-09 Security group opened to the internet (T1562.007)"
      sources = ["aws.ec2"]
      names   = ["AuthorizeSecurityGroupIngress"]
      # content filter: only rules open to the whole internet, in each shape CloudTrail records them
      # (a list of permissions, its IPv6 half, or the short form for a single rule). "/0" is everyone.
      filter = jsonencode({
        "$or" = [
          { requestParameters = { ipPermissions = { items = { ipRanges = { items = { cidrIp = [{ suffix = "/0" }] } } } } } },
          { requestParameters = { ipPermissions = { items = { ipv6Ranges = { items = { cidrIpv6 = [{ suffix = "/0" }] } } } } } },
          { requestParameters = { cidrIp = [{ suffix = "/0" }] } },
        ]
      })
    }
    "mun-19-protection-removed" = {
      title = "MUN-19 Network logging or threat protection removed (T1562.008)"
      sources = ["aws.ec2", "aws.route53resolver", "aws.guardduty", "aws.config", "aws.securityhub", "aws.waf",
      "aws.waf-regional", "aws.wafv2", "aws.bedrock"]
      names = ["DeleteFlowLogs", "DeleteResolverQueryLogConfig", "DisassociateResolverQueryLogConfig", "DeleteDetector",
        "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DisableSecurityHub", "DeleteWebACL",
      "DeleteGuardrail", "DeleteModelInvocationLoggingConfiguration"]
      filter = "{}"
    }
    "mun-24-disk-shared" = {
      title   = "MUN-24 Snapshot, image or disk shared outside the account (T1537)"
      sources = ["aws.ec2", "aws.rds", "aws.ram"]
      names = ["ModifyImageAttribute", "ModifySnapshotAttribute", "ModifyDBSnapshotAttribute",
      "ModifyDBClusterSnapshotAttribute", "AssociateResourceShare", "CreateResourceShare"]
      filter = "{}"
    }
    "mun-27-function-opened" = {
      title   = "MUN-27 Lambda function opened outside the account (T1098)"
      sources = ["aws.lambda"]
      # Lambda puts its API version in the event name
      names  = ["AddPermission20150331", "AddPermission20150331v2"]
      filter = "{}"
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
    source        = each.value.sources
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

# ---------------------------------------------------------------------------
# IAM events live in us-east-1: forward them here so the rules above can see them.
# ---------------------------------------------------------------------------
locals {
  iam_realtime_names = distinct(flatten([
    for d in values(local.realtime_detections) : d.names if contains(d.sources, "aws.iam")
  ]))
  home_bus_arn = "arn:aws:events:${var.region}:${local.account_id}:event-bus/default"
}

resource "aws_iam_role" "iam_event_forwarder" {
  name                 = "muninn-iam-event-forwarder"
  path                 = "/service/"
  description          = "EventBridge forwards IAM CloudTrail events from us-east-1 to Asgard's region"
  permissions_boundary = local.boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
  depends_on = [aws_iam_policy.workload_boundary]
}

resource "aws_iam_role_policy" "iam_event_forwarder" {
  name = "put-events-home-bus"
  role = aws_iam_role.iam_event_forwarder.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ForwardToHomeBus"
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = local.home_bus_arn
    }]
  })
}

resource "aws_cloudwatch_event_rule" "iam_forward" {
  provider    = aws.us_east_1
  name        = "muninn-iam-forward-to-${var.region}"
  description = "IAM events for Muninn's real-time rules (IAM only delivers to us-east-1)"

  event_pattern = jsonencode({
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = { eventName = local.iam_realtime_names }
  })
}

resource "aws_cloudwatch_event_target" "iam_forward" {
  provider = aws.us_east_1
  rule     = aws_cloudwatch_event_rule.iam_forward.name
  arn      = local.home_bus_arn
  role_arn = aws_iam_role.iam_event_forwarder.arn
}

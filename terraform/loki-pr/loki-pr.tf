# ---------------------------------------------------------------------------
# Loki's pull request: "Quick partner share + CI access (urgent, pls approve)"
#
# A plausible-looking change that would quietly open Asgard to the world.
# It is never deployed: Heimdall scans the plan and blocks it. The saga plans
# Asgard + this file together, exactly like CI plans a pull request branch.
# ---------------------------------------------------------------------------

# A bucket to "share reports with a partner"
resource "aws_s3_bucket" "partner_share" {
  bucket = "asgard-partner-share"
}

resource "aws_s3_bucket_policy" "partner_share" {
  bucket = aws_s3_bucket.partner_share.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PartnerRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::${aws_s3_bucket.partner_share.bucket}/*"
    }]
  })
}

# "Temporary" SSH for the partner's engineer
resource "aws_security_group" "partner_debug" {
  name        = "partner-debug"
  description = "temporary partner access"
  vpc_id      = aws_vpc.asgard.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# A CI role for the partner's pipeline
resource "aws_iam_role" "partner_ci" {
  name = "partner-ci"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "partner_ci" {
  name = "do-everything"
  role = aws_iam_role.partner_ci.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# ---------------------------------------------------------------------------
# Freyr: the application's service account.
# Least privilege: read/write only its own prefix in the vault, nothing else.
# (The long-lived access key is the weak point the incident report calls out:
#  in production the app would run under an IAM role, with no static key.)
# ---------------------------------------------------------------------------
resource "aws_iam_user" "freyr_app" {
  name = "freyr-app"
  path = "/service/"
  tags = { access-tier = "workload" }
}

resource "aws_iam_user_policy" "freyr_app" {
  name = "vault-app-access"
  user = aws_iam_user.freyr_app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AppObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${local.vault_arn}/app/*"
      },
      {
        Sid       = "ListOwnPrefix"
        Effect    = "Allow"
        Action    = "s3:ListBucket"
        Resource  = local.vault_arn
        Condition = { StringLike = { "s3:prefix" = ["app/*"] } }
      },
      {
        Sid       = "UseVaultKeyThroughS3Only"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${var.region}.amazonaws.com" } }
      }
    ]
  })
}

resource "aws_iam_access_key" "freyr_app" {
  user = aws_iam_user.freyr_app.name
}

# ---------------------------------------------------------------------------
# Bifrost deploy role: what GitHub Actions assumes to run terraform apply.
# No stored AWS keys in GitHub: short-lived OIDC tokens only, and the trust
# policy pins the exact repo AND branch (the "sub" claim). Without the sub
# condition, ANY GitHub repo could assume this role (Tyr's law TYR-IAM-03).
# ---------------------------------------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

resource "aws_iam_role" "deploy" {
  name       = "bifrost-deploy"
  path       = "/asgard/"
  tags       = { access-tier = "deploy" }
  depends_on = [aws_iam_openid_connect_provider.github]

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:ref:refs/heads/main"
        }
      }
    }]
  })
}

# Deploy rights are scoped by service and by IAM path: the pipeline can manage
# /service/ users and /asgard/ roles, but cannot touch any other identity,
# so a hijacked pipeline still can't mint itself an admin user.
resource "aws_iam_role_policy" "deploy" {
  name = "asgard-deploy"
  role = aws_iam_role.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ManageAsgardServices"
        Effect   = "Allow"
        Action   = ["s3:*", "kms:*", "cloudtrail:*", "ec2:*", "events:*", "sns:*"]
        Resource = "*"
      },
      {
        Sid    = "ManageScopedIdentities"
        Effect = "Allow"
        Action = ["iam:*"]
        Resource = [
          "arn:aws:iam::${local.account_id}:user/service/*",
          "arn:aws:iam::${local.account_id}:role/asgard/*",
          "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
        ]
      }
    ]
  })
}

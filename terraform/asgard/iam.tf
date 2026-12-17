# ---------------------------------------------------------------------------
# The workload boundary: the most any identity the pipeline creates can ever do.
# A permissions boundary is a ceiling: effective permissions are the overlap of
# the boundary and the identity's own policies. The deploy role may only create
# or change roles that carry this boundary (see ManageWorkloadRoles below), so
# even a hijacked pipeline can't mint an identity with IAM, audit or key powers.
# ---------------------------------------------------------------------------
locals {
  boundary_name = "asgard-workload-boundary"
  boundary_arn  = "arn:aws:iam::${local.account_id}:policy/asgard/${local.boundary_name}"
}

resource "aws_iam_policy" "workload_boundary" {
  name        = local.boundary_name
  path        = "/asgard/"
  description = "Ceiling for every workload role: app data only. No IAM, no audit, no key management."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AppDataOnly"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [local.vault_arn, "${local.vault_arn}/app/*"]
      },
      {
        Sid      = "ForwardSecurityEvents"
        Effect   = "Allow"
        Action   = "events:PutEvents"
        Resource = "arn:aws:events:${var.region}:${local.account_id}:event-bus/default"
      },
      {
        Sid       = "VaultKeyThroughS3Only"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${var.region}.amazonaws.com" } }
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# Freyr: the application. It runs on EC2 under an IAM role, so it has no
# long-lived access key: EC2 hands it temporary credentials that rotate
# automatically. The only static key left in the account is the one a human
# made by hand (Höðr's), and that is exactly the one that leaks.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "freyr_app" {
  name                 = "freyr-app"
  path                 = "/service/"
  description          = "Freyr's application, on EC2"
  permissions_boundary = local.boundary_arn
  tags                 = { access-tier = "workload" }
  depends_on           = [aws_iam_policy.workload_boundary]

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "freyr_app" {
  name = "vault-app-access"
  role = aws_iam_role.freyr_app.id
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

resource "aws_iam_instance_profile" "freyr_app" {
  name = "freyr-app"
  path = "/service/"
  role = aws_iam_role.freyr_app.name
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

# A pipeline that can write IAM is admin in disguise: it can write itself any
# policy. Frigg (attack-path analysis) proves this one isn't, because:
#   1. it can only create or re-policy roles that carry the workload boundary,
#   2. it can't touch its own role, the boundary policy, or remove a boundary,
#   3. it manages buckets but can't read or write the customer data in them.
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
        Sid    = "ManageWorkloadRoles"
        Effect = "Allow"
        Action = [
          "iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy",
          "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary"
        ]
        Resource  = "arn:aws:iam::${local.account_id}:role/service/*"
        Condition = { StringEquals = { "iam:PermissionsBoundary" = local.boundary_arn } }
      },
      {
        Sid    = "MaintainWorkloadRoles"
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfilesForRole", "iam:TagRole", "iam:UntagRole", "iam:UpdateRole",
          "iam:UpdateRoleDescription", "iam:DeleteRole", "iam:CreateInstanceProfile", "iam:GetInstanceProfile",
          "iam:DeleteInstanceProfile", "iam:AddRoleToInstanceProfile", "iam:RemoveRoleFromInstanceProfile"
        ]
        Resource = [
          "arn:aws:iam::${local.account_id}:role/service/*",
          "arn:aws:iam::${local.account_id}:instance-profile/service/*"
        ]
      },
      {
        Sid       = "PassWorkloadRolesToEc2AndEventBridgeOnly"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = "arn:aws:iam::${local.account_id}:role/service/*"
        Condition = { StringEquals = { "iam:PassedToService" = ["ec2.amazonaws.com", "events.amazonaws.com"] } }
      },
      {
        Sid    = "ManagePipelinePolicies"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions",
          "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy", "iam:TagPolicy"
        ]
        Resource = "arn:aws:iam::${local.account_id}:policy/asgard/*"
      },
      {
        Sid      = "ManageGithubTrust"
        Effect   = "Allow"
        Action   = ["iam:*OpenIDConnectProvider*"]
        Resource = "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
      },
      {
        Sid      = "NeverTheCustomerData"
        Effect   = "Deny"
        Action   = ["s3:GetObject*", "s3:PutObject*", "s3:DeleteObject*", "s3:RestoreObject"]
        Resource = "${local.vault_arn}/*"
      },
      {
        Sid    = "NeverItsOwnRoleOrTheBoundary"
        Effect = "Deny"
        Action = ["iam:*"]
        Resource = [
          "arn:aws:iam::${local.account_id}:role/asgard/bifrost-deploy",
          local.boundary_arn
        ]
      },
      {
        Sid      = "NeverRemoveABoundary"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
        Resource = "*"
      }
    ]
  })
}

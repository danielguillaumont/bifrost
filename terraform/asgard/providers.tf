# One provider block works for both worlds:
#   - real AWS:  leave aws_endpoint null, credentials come from OIDC / the environment
#   - emulator:  bifrost sets aws_endpoint to the Ratatoskr proxy in front of moto
provider "aws" {
  region = var.region

  skip_credentials_validation = var.aws_endpoint != null
  skip_requesting_account_id  = var.aws_endpoint != null
  skip_metadata_api_check     = var.aws_endpoint != null
  s3_use_path_style           = var.aws_endpoint != null

  endpoints {
    cloudtrail = var.aws_endpoint
    ec2        = var.aws_endpoint
    events     = var.aws_endpoint
    iam        = var.aws_endpoint
    kms        = var.aws_endpoint
    s3         = var.aws_endpoint
    sns        = var.aws_endpoint
    sts        = var.aws_endpoint
  }

  default_tags {
    tags = {
      owner       = "platform-team"
      cost-center = "cc-1042"
      managed-by  = "terraform"
      realm       = "asgard"
    }
  }
}

# IAM's CloudTrail events reach EventBridge only in us-east-1 (see detection.tf).
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  skip_credentials_validation = var.aws_endpoint != null
  skip_requesting_account_id  = var.aws_endpoint != null
  skip_metadata_api_check     = var.aws_endpoint != null
  s3_use_path_style           = var.aws_endpoint != null

  endpoints {
    cloudtrail = var.aws_endpoint
    ec2        = var.aws_endpoint
    events     = var.aws_endpoint
    iam        = var.aws_endpoint
    kms        = var.aws_endpoint
    s3         = var.aws_endpoint
    sns        = var.aws_endpoint
    sts        = var.aws_endpoint
  }

  default_tags {
    tags = {
      owner       = "platform-team"
      cost-center = "cc-1042"
      managed-by  = "terraform"
      realm       = "asgard"
    }
  }
}

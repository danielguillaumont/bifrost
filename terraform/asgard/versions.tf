terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.100"
    }
  }

  # State location is passed at init time:
  #   terraform init -backend-config="path=../../runtime/asgard.tfstate"
  # On a real team this would be an S3 backend with locking and encryption.
  backend "local" {}
}

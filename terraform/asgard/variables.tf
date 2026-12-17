variable "region" {
  description = "AWS region for Asgard."
  type        = string
  default     = "ca-central-1"
}

variable "aws_endpoint" {
  description = "Custom AWS API endpoint (the local emulator). Leave null for real AWS."
  type        = string
  default     = null
}

variable "github_repo" {
  description = "owner/name of the only GitHub repository allowed to deploy through the CI role."
  type        = string
  default     = "danielguillaumont/bifrost"
}

variable "admin_cidr" {
  description = "Network allowed to reach admin ports (SSH). Never 0.0.0.0/0."
  type        = string
  default     = "10.20.0.0/16"
}

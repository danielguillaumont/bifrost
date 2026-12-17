resource "aws_vpc" "asgard" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "asgard-vpc" }
}

resource "aws_subnet" "app" {
  vpc_id     = aws_vpc.asgard.id
  cidr_block = "10.20.1.0/24"

  tags = { Name = "asgard-app" }
}

# Adopt the default security group and strip every rule from it (EC2.2):
# nothing should ever land in it by accident and get access.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.asgard.id
  tags   = { Name = "asgard-default-locked" }
}

# Public HTTPS for the app. 443 from the internet is fine; it's not an admin port.
resource "aws_security_group" "web" {
  name        = "valhalla-web"
  description = "Public HTTPS into the app"
  vpc_id      = aws_vpc.asgard.id

  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS out (AWS APIs, updates)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "valhalla-web" }
}

# SSH only from inside the VPC (EC2.13). Rules are inline on purpose:
# Terraform then owns the full rule set and shows any hand-added rule as drift.
resource "aws_security_group" "admin" {
  name        = "valhalla-admin"
  description = "SSH from the internal network only"
  vpc_id      = aws_vpc.asgard.id

  ingress {
    description = "SSH from inside the VPC"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  tags = { Name = "valhalla-admin" }
}

# Network-level audit trail (EC2.6).
resource "aws_flow_log" "asgard" {
  vpc_id               = aws_vpc.asgard.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = aws_s3_bucket.logs.arn # lands under AWSLogs/<account>/vpcflowlogs/

  tags = { Name = "asgard-flow-logs" }
}

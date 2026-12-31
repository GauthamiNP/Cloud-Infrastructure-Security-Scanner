terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = { Project = local.name }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

locals {
  name = "tfscan-sandbox"
}

output "region" {
  value = var.region
}

output "vpc_id" {
  value = aws_vpc.sandbox.id
}

output "app_security_group_id" {
  value = aws_security_group.app.id
}

output "s3_prefix_list_id" {
  value = aws_vpc_endpoint.s3.prefix_list_id
}

output "bucket" {
  value = aws_s3_bucket.data.id
}

output "role_name" {
  value = aws_iam_role.app.name
}

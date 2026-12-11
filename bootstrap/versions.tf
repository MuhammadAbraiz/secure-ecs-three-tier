terraform {
  # S3 native state locking (use_lockfile) is generally available from 1.11.
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # The first apply ran with local state, because this stack creates the
  # bucket; the state was then moved in with `terraform init -migrate-state`.
  # bucket and kms_key_id come from -backend-config (see bootstrap.hcl.example).
  # kms_key_id is required: with encrypt alone Terraform asks for AES256,
  # which the bucket policy refuses. The key sits outside state/, so the
  # pipeline roles can't read it.
  backend "s3" {
    key          = "bootstrap/terraform.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region = var.region

  # Stops a mistyped profile from touching another account.
  allowed_account_ids = [var.aws_account_id]

  default_tags {
    tags = {
      Project   = var.project
      ManagedBy = "terraform-bootstrap"
      Repo      = "${var.github_owner}/${var.github_repo}"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

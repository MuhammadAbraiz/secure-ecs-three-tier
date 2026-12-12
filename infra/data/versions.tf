terraform {
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.13"
    }
  }

  # bucket and kms_key_id come from -backend-config in CI. kms_key_id is
  # required: without it the backend asks S3 for SSE-S3 and the bucket
  # policy refuses the write.
  backend "s3" {
    key          = "state/data.tfstate"
    region       = "us-east-1"
    use_lockfile = true
    encrypt      = true
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.aws_account_id]

  default_tags {
    tags = {
      Project   = var.project
      ManagedBy = "terraform"
      Repo      = "MuhammadAbraiz/secure-ecs-three-tier"
    }
  }
}

data "aws_caller_identity" "current" {}

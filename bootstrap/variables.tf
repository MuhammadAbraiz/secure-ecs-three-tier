variable "aws_account_id" {
  description = "The only account this stack may run in"
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "project" {
  description = "Prefix for every resource name and the Project tag"
  type        = string
  default     = "taskapp"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,15}$", var.project))
    error_message = "Lowercase letters, digits and hyphens, 3 to 16 characters."
  }
}

variable "github_owner" {
  type    = string
  default = "MuhammadAbraiz"
}

variable "github_owner_id" {
  description = "Numeric ID of the repo owner: gh api repos/OWNER/REPO --jq .owner.id"
  type        = string
}

variable "github_repo" {
  type    = string
  default = "secure-ecs-three-tier"
}

variable "github_repo_id" {
  description = "Numeric ID of the repo: gh api repos/OWNER/REPO --jq .id"
  type        = string
}

variable "budget_email" {
  description = "Where budget alerts go. Keep it in an untracked tfvars file."
  type        = string
  sensitive   = true
}

variable "monthly_budget_usd" {
  type    = number
  default = 25
}

variable "domain_name" {
  description = "Apex domain for the public hosted zone. Kept in terraform.tfvars, not in git."
  type        = string
  validation {
    condition     = can(regex("^([a-z0-9-]+\\.)+[a-z]{2,}$", var.domain_name))
    error_message = "Must be a lowercase domain name such as example.com."
  }
}

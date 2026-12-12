variable "aws_account_id" {
  type = string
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
  type    = string
  default = "taskapp"
}

variable "hosted_zone_id" {
  description = "Public hosted zone from bootstrap; the domain is read from it"
  type        = string
}

variable "app_subdomain" {
  type    = string
  default = "app"
}

variable "kms_key_arn" {
  description = "Project key from bootstrap, for log groups"
  type        = string
}

variable "workload_boundary_arn" {
  description = "Permissions boundary from bootstrap, required on every role"
  type        = string
}

# Which images run. Set in release.auto.tfvars by a reviewed PR; digests,
# never tags, so the exact bytes that were scanned and signed are what runs.
variable "api_image_digest" {
  type = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.api_image_digest))
    error_message = "Must be an image digest (sha256:...)."
  }
}

variable "web_image_digest" {
  type = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.web_image_digest))
    error_message = "Must be an image digest (sha256:...)."
  }
}

variable "desired_count" {
  description = "Tasks per service. One keeps the bill low; raise it for availability."
  type        = number
  default     = 1
}

variable "signing_profile_name" {
  description = "AWS Signer profile that ECR managed signing uses (bootstrap output signing_profile_arn)"
  type        = string
}

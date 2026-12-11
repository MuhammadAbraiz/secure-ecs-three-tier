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

variable "kms_key_arn" {
  description = "Project key from bootstrap, for the flow log group"
  type        = string
}

variable "workload_boundary_arn" {
  description = "Permissions boundary from bootstrap, required on every role"
  type        = string
}

variable "az_ids" {
  description = "Two Availability Zone IDs (aws ec2 describe-availability-zones)"
  type        = list(string)
  default     = ["use1-az1", "use1-az2"]
  validation {
    condition     = length(var.az_ids) == 2
    error_message = "This design uses exactly two Availability Zones."
  }
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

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
  description = "Project key from bootstrap: storage, Performance Insights, the master secret, logs"
  type        = string
}

variable "workload_boundary_arn" {
  description = "Permissions boundary from bootstrap, required on every role"
  type        = string
}

variable "instance_class" {
  description = "Smallest Graviton class. Enough for a demo; raise it for real load."
  type        = string
  default     = "db.t4g.micro"
}

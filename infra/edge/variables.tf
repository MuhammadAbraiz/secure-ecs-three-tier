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

# The zone ID comes from a repo secret. The domain name itself is read from
# the zone, so it never appears in this repo.
variable "hosted_zone_id" {
  description = "Public hosted zone from bootstrap (terraform output hosted_zone_id)"
  type        = string
  validation {
    condition     = can(regex("^Z[A-Z0-9]{8,32}$", var.hosted_zone_id))
    error_message = "Must be a Route 53 hosted zone ID."
  }
}

variable "app_subdomain" {
  description = "The app is served at <app_subdomain>.<zone name>"
  type        = string
  default     = "app"
}

variable "rate_limit_per_5_minutes" {
  description = "Requests one IP may send in 5 minutes before WAF blocks it"
  type        = number
  default     = 500
  validation {
    condition     = var.rate_limit_per_5_minutes >= 100
    error_message = "Too low for a single-page app that loads its assets and calls the API."
  }
}

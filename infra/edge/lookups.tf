# Everything this stack needs from bootstrap, infra/network and
# infra/identity is looked up by name or tag, not passed by hand.

locals {
  account_id    = data.aws_caller_identity.current.account_id
  app_fqdn      = "${var.app_subdomain}.${data.aws_route53_zone.public.name}"
  alb_logs      = "${var.project}-alb-logs-${local.account_id}"
  waf_log_group = "aws-waf-logs-${var.project}"
}

data "aws_route53_zone" "public" {
  zone_id = var.hosted_zone_id
}

data "aws_vpc" "main" {
  tags = { Name = var.project }
}

data "aws_subnets" "public" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.main.id]
  }
  tags = { Tier = "public" }
}

data "aws_acm_certificate" "app" {
  domain   = local.app_fqdn
  statuses = ["ISSUED"]
  # The lookup searches RSA 2048 only unless told otherwise; infra/identity
  # issues an ECDSA P-256 certificate.
  key_types   = ["EC_prime256v1"]
  most_recent = true
}

data "aws_cloudwatch_log_group" "waf" {
  name = local.waf_log_group
}

# Everything this stack needs from the other stacks, looked up by name or tag.

locals {
  account_id   = data.aws_caller_identity.current.account_id
  app_fqdn     = "${var.app_subdomain}.${data.aws_route53_zone.public.name}"
  registry     = "${local.account_id}.dkr.ecr.${var.region}.amazonaws.com"
  jwks_bucket  = "${var.project}-jwks-${local.account_id}"
  user_pool_id = one(data.aws_cognito_user_pools.main.ids)
  web_client   = one([for c in data.aws_cognito_user_pool_client.all : c if c.name == "${var.project}-web"])
}

data "aws_route53_zone" "public" {
  zone_id = var.hosted_zone_id
}

data "aws_vpc" "main" {
  tags = { Name = var.project }
}

data "aws_subnets" "private" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.main.id]
  }
  tags = { Tier = "private" }
}

data "aws_route_table" "private" {
  vpc_id = data.aws_vpc.main.id
  tags   = { Name = "${var.project}-private" }
}

# S3 gateway endpoint's prefix list, for the tasks' egress rule.
data "aws_prefix_list" "s3" {
  name = "com.amazonaws.${var.region}.s3"
}

data "aws_lb" "edge" {
  name = "${var.project}-edge"
}

data "aws_lb_listener" "https" {
  load_balancer_arn = data.aws_lb.edge.arn
  port              = 443
}

data "aws_security_group" "alb" {
  vpc_id = data.aws_vpc.main.id
  name   = "${var.project}-alb"
}

data "aws_cognito_user_pools" "main" {
  name = "${var.project}-users"
}

data "aws_cognito_user_pool" "main" {
  user_pool_id = local.user_pool_id
}

data "aws_cognito_user_pool_clients" "main" {
  user_pool_id = local.user_pool_id
}

data "aws_cognito_user_pool_client" "all" {
  for_each     = toset(data.aws_cognito_user_pool_clients.main.client_ids)
  user_pool_id = local.user_pool_id
  client_id    = each.value
}

# The signature check lives in the bootstrap, out of this pipeline's reach.
data "aws_lambda_function" "signature_check" {
  function_name = "${var.project}-signature-check"
}

# The database and its security group (infra/data).
data "aws_db_instance" "main" {
  db_instance_identifier = "${var.project}-db"
}

data "aws_security_group" "db" {
  vpc_id = data.aws_vpc.main.id
  name   = "${var.project}-db"
}

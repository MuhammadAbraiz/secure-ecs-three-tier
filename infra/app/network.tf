# The tasks run in private subnets with no route to the internet. They reach
# AWS through these interface endpoints (ECR, CloudWatch Logs) and the S3
# gateway endpoint from infra/network. Interface endpoints bill per hour per
# AZ, which is why they live in this stack and go away with a teardown.

# ---------- Security groups ----------
resource "aws_security_group" "endpoints" {
  name        = "${var.project}-endpoints"
  description = "Interface endpoints: HTTPS from the app tasks only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-endpoints" }
}

resource "aws_security_group" "web" {
  #checkov:skip=CKV2_AWS_5:Attached to the web ECS service (services.tf). The plan scan can't see attachments made through an ECS service's network configuration; the code scan does.
  name        = "${var.project}-web"
  description = "Web tasks: 8080 from the load balancer only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-web" }
}

resource "aws_security_group" "api" {
  #checkov:skip=CKV2_AWS_5:Attached to the api ECS service (services.tf). The plan scan can't see attachments made through an ECS service's network configuration; the code scan does.
  name        = "${var.project}-api"
  description = "API tasks: 8000 from the load balancer only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-api" }
}

locals {
  tasks = {
    web = { sg = aws_security_group.web.id, port = 8080 }
    api = { sg = aws_security_group.api.id, port = 8000 }
  }
}

# Load balancer -> tasks, on the container port only.
resource "aws_vpc_security_group_egress_rule" "alb_to_tasks" {
  for_each                     = local.tasks
  security_group_id            = data.aws_security_group.alb.id
  description                  = "To the ${each.key} tasks"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
  referenced_security_group_id = each.value.sg
}

resource "aws_vpc_security_group_ingress_rule" "tasks_from_alb" {
  for_each                     = local.tasks
  security_group_id            = each.value.sg
  description                  = "From the load balancer"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
  referenced_security_group_id = data.aws_security_group.alb.id
}

# Tasks -> interface endpoints and S3 (image layers, the JWKS copy). Nothing
# else: no internet, no other subnets. The API also reaches the database
# (rules below the endpoints).
resource "aws_vpc_security_group_egress_rule" "tasks_to_endpoints" {
  for_each                     = local.tasks
  security_group_id            = each.value.sg
  description                  = "HTTPS to the interface endpoints"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.endpoints.id
}

resource "aws_vpc_security_group_egress_rule" "tasks_to_s3" {
  for_each          = local.tasks
  security_group_id = each.value.sg
  description       = "HTTPS to S3 through the gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = data.aws_prefix_list.s3.id
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_tasks" {
  for_each                     = local.tasks
  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS from the ${each.key} tasks"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = each.value.sg
}

# ---------- Interface endpoints ----------
# Each endpoint allows only the calls the tasks make, only by principals in
# this account, only on resources in this account. A stolen credential from
# elsewhere, or a copy to someone else's registry or log group, is refused
# at the endpoint.
locals {
  ecr_pull_actions = [
    "ecr:GetAuthorizationToken",
    "ecr:BatchGetImage",
    "ecr:GetDownloadUrlForLayer",
    "ecr:BatchCheckLayerAvailability",
  ]

  interface_endpoints = {
    "ecr.api" = { purpose = "Image manifests and auth tokens", actions = local.ecr_pull_actions }
    "ecr.dkr" = { purpose = "Docker registry API", actions = local.ecr_pull_actions }
    "logs"    = { purpose = "Container logs", actions = ["logs:CreateLogStream", "logs:PutLogEvents"] }
  }
}

data "aws_iam_policy_document" "endpoint" {
  for_each = local.interface_endpoints

  statement {
    actions   = each.value.actions
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = [local.account_id]
    }
    # IfExists: calls with no resource (ecr:GetAuthorizationToken) carry no
    # aws:ResourceAccount, and must still work.
    condition {
      test     = "StringEqualsIfExists"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = local.interface_endpoints
  vpc_id              = data.aws_vpc.main.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = data.aws_subnets.private.ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  policy              = data.aws_iam_policy_document.endpoint[each.key].json
  tags                = { Name = "${var.project}-${each.key}", Purpose = each.value.purpose }
}

# ---------- API tasks -> database (infra/data) ----------
# Both sides of the rule live here, next to the API's group: the data stack
# doesn't need to know the API exists.
resource "aws_vpc_security_group_egress_rule" "api_to_db" {
  security_group_id            = aws_security_group.api.id
  description                  = "PostgreSQL"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = data.aws_security_group.db.id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_api" {
  security_group_id            = data.aws_security_group.db.id
  description                  = "PostgreSQL from the API tasks"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.api.id
}

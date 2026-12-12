# Every role carries the bootstrap boundary and an inline policy written
# here. No managed policies (the apply role is denied attaching them).

locals {
  repos = {
    web = "arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.project}/web"
    api = "arn:aws:ecr:${var.region}:${local.account_id}:repository/${var.project}/api"
  }
}

data "aws_iam_policy_document" "ecs_tasks_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# ---------- Task execution role: pull the image, write logs ----------
resource "aws_iam_role" "execution" {
  name                 = "${var.project}-ecs-execution"
  description          = "ECS pulls project images and writes container logs"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_trust.json
  permissions_boundary = var.workload_boundary_arn
}

data "aws_iam_policy_document" "execution" {
  statement {
    sid       = "EcrToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid       = "PullProjectImages"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = values(local.repos)
  }
  # ECR repositories are encrypted with the project key.
  statement {
    sid       = "DecryptImages"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ecr.${var.region}.amazonaws.com"]
    }
  }
  statement {
    sid       = "ContainerLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [for g in aws_cloudwatch_log_group.service : "${g.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "execution" {
  name   = "execution"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.execution.json
}

# ---------- API task role: read the JWKS copy ----------
# The web container calls nothing in AWS, so it gets no task role at all.
resource "aws_iam_role" "api_task" {
  name                 = "${var.project}-api-task"
  description          = "The API container: reads the Cognito JWKS copy, signs in to the database"
  assume_role_policy   = data.aws_iam_policy_document.ecs_tasks_trust.json
  permissions_boundary = var.workload_boundary_arn
}

data "aws_iam_policy_document" "api_task" {
  statement {
    sid       = "ReadJwks"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${local.jwks_bucket}/jwks.json"]
  }

  # IAM database authentication: this database, this database user only.
  statement {
    sid       = "ConnectAsAppUser"
    actions   = ["rds-db:connect"]
    resources = ["arn:aws:rds-db:${var.region}:${local.account_id}:dbuser:${data.aws_db_instance.main.resource_id}/taskapp_app"]
  }
}

resource "aws_iam_role_policy" "api_task" {
  name   = "api"
  role   = aws_iam_role.api_task.id
  policy = data.aws_iam_policy_document.api_task.json
}

# ---------- ECS infrastructure role: blue/green traffic shifts, hooks ----------
data "aws_iam_policy_document" "ecs_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "ecs_infrastructure" {
  name                 = "${var.project}-ecs-infrastructure"
  description          = "ECS shifts traffic between target groups and runs deploy hooks"
  assume_role_policy   = data.aws_iam_policy_document.ecs_trust.json
  permissions_boundary = var.workload_boundary_arn
}

# AmazonECSInfrastructureRolePolicyForLoadBalancers, narrowed to this
# stack's target groups and listener rules, plus the signature check hook
# (in the bootstrap; the boundary allows invoking no other function).
data "aws_iam_policy_document" "ecs_infrastructure" {
  statement {
    sid = "ReadLoadBalancer"
    actions = [
      "elasticloadbalancing:DescribeListeners",
      "elasticloadbalancing:DescribeRules",
      "elasticloadbalancing:DescribeTargetGroups",
      "elasticloadbalancing:DescribeTargetHealth",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "RegisterTargets"
    actions   = ["elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets"]
    resources = [for tg in aws_lb_target_group.app : tg.arn]
  }
  statement {
    sid       = "ShiftTraffic"
    actions   = ["elasticloadbalancing:ModifyRule"]
    resources = [for r in aws_lb_listener_rule.app : r.arn]
  }
  statement {
    sid       = "RunSignatureCheck"
    actions   = ["lambda:InvokeFunction"]
    resources = [data.aws_lambda_function.signature_check.arn]
  }
}

resource "aws_iam_role_policy" "ecs_infrastructure" {
  name   = "infrastructure"
  role   = aws_iam_role.ecs_infrastructure.id
  policy = data.aws_iam_policy_document.ecs_infrastructure.json
}

# IAM changes take a few seconds to reach every endpoint. When this role's
# permissions change, the services wait, so ECS's first call to the hook
# isn't refused with the old policy.
resource "time_sleep" "infrastructure_permissions" {
  create_duration = "30s"
  triggers = {
    policy = aws_iam_role_policy.ecs_infrastructure.policy
  }
}

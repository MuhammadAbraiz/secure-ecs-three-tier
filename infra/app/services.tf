# Task definitions and services. Both containers run with a read-only root
# filesystem, a numeric non-root user, every Linux capability dropped, on
# Graviton (ARM64), in private subnets with no public IP.

locals {
  # The database from infra/data. No password anywhere: the API signs in as
  # taskapp_app with a 15-minute IAM token and verifies the server's
  # certificate and host name (verify-full).
  db_env = {
    DB_HOST    = data.aws_db_instance.main.address
    DB_PORT    = tostring(data.aws_db_instance.main.port)
    DB_NAME    = data.aws_db_instance.main.db_name
    DB_USER    = "taskapp_app"
    DB_AUTH    = "iam"
    DB_SSLMODE = "verify-full"
  }

  # Written out in full, including the values AWS fills in (empty lists,
  # hostPort), so the stored definition matches and plans stay clean.
  common_container = {
    essential              = true
    systemControls         = []
    volumesFrom            = []
    readonlyRootFilesystem = true
    privileged             = false
    linuxParameters = {
      initProcessEnabled = true
      capabilities       = { add = [], drop = ["ALL"] }
    }
    stopTimeout = 30
  }

  containers = {
    web = merge(local.common_container, {
      name         = "web"
      image        = "${local.registry}/${var.project}/web@${var.web_image_digest}"
      user         = "101"
      portMappings = [{ containerPort = 8080, hostPort = 8080, protocol = "tcp" }]
      environment = [
        { name = "COGNITO_DOMAIN", value = "${data.aws_cognito_user_pool.main.domain}.auth.${var.region}.amazoncognito.com" },
        { name = "COGNITO_CLIENT_ID", value = local.web_client.id },
      ]
      mountPoints = [
        { sourceVolume = "tmp", containerPath = "/tmp", readOnly = false },
        { sourceVolume = "nginx-conf", containerPath = "/etc/nginx/conf.d", readOnly = false },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.service["web"].name
          awslogs-region        = var.region
          awslogs-stream-prefix = "web"
        }
      }
    })

    api = merge(local.common_container, {
      name         = "api"
      image        = "${local.registry}/${var.project}/api@${var.api_image_digest}"
      user         = "10001:10001"
      portMappings = [{ containerPort = 8000, hostPort = 8000, protocol = "tcp" }]
      environment = [for k, v in merge(local.db_env, {
        COGNITO_USER_POOL_ID = local.user_pool_id
        COGNITO_CLIENT_ID    = local.web_client.id
        JWKS_BUCKET          = local.jwks_bucket
        JWKS_BUCKET_OWNER    = local.account_id
      }) : { name = k, value = v }]
      mountPoints = [
        { sourceVolume = "tmp", containerPath = "/tmp", readOnly = false },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.service["api"].name
          awslogs-region        = var.region
          awslogs-stream-prefix = "api"
        }
      }
    })
  }

  volumes = {
    web = ["tmp", "nginx-conf"]
    api = ["tmp"]
  }
}

resource "aws_ecs_task_definition" "app" {
  for_each                 = local.containers
  family                   = "${var.project}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = each.key == "api" ? aws_iam_role.api_task.arn : null
  container_definitions    = jsonencode([each.value])

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  # Task-scoped scratch space, owned by the container user (see the VOLUME
  # lines in the Dockerfiles). Gone when the task stops.
  dynamic "volume" {
    for_each = local.volumes[each.key]
    content {
      name = volume.value
    }
  }
}

resource "aws_ecs_service" "app" {
  for_each               = local.containers
  name                   = each.key
  cluster                = aws_ecs_cluster.main.id
  task_definition        = aws_ecs_task_definition.app[each.key].arn
  desired_count          = var.desired_count
  platform_version       = "1.4.0"
  enable_execute_command = false
  propagate_tags         = "SERVICE"

  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }

  network_configuration {
    subnets          = data.aws_subnets.private.ids
    security_groups  = [local.tasks[each.key].sg]
    assign_public_ip = false
  }

  health_check_grace_period_seconds = 30

  # When the signature check itself changes (its code or its Terraform),
  # redeploy, so the running revision is checked again by the new gate.
  force_new_deployment = true
  triggers = {
    signature_check = sha256(join("", [
      filesha256("${path.module}/hook.tf"),
      filesha256("${path.module}/functions/signature_check/handler.py"),
    ]))
  }

  # Blue/green: ECS starts the new revision in the alternate target group,
  # checks it, then moves the listener rule. Before any task starts, the
  # signature check must say yes.
  deployment_configuration {
    strategy             = "BLUE_GREEN"
    bake_time_in_minutes = 2

    lifecycle_hook {
      hook_target_arn  = aws_lambda_function.signature_check.arn
      role_arn         = aws_iam_role.ecs_infrastructure.arn
      lifecycle_stages = ["PRE_SCALE_UP"]
    }
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.app["${each.key}-blue"].arn
    container_name   = each.key
    container_port   = local.tasks[each.key].port

    advanced_configuration {
      alternate_target_group_arn = aws_lb_target_group.app["${each.key}-green"].arn
      production_listener_rule   = aws_lb_listener_rule.app[each.key].arn
      role_arn                   = aws_iam_role.ecs_infrastructure.arn
    }
  }

  depends_on = [
    aws_iam_role_policy.ecs_infrastructure,
    time_sleep.hook_permissions,
    aws_vpc_endpoint.interface,
    aws_ecs_cluster_capacity_providers.main,
  ]
}

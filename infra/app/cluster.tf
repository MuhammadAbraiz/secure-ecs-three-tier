resource "aws_ecs_cluster" "main" {
  #checkov:skip=CKV_AWS_65:Container Insights bills per metric per task; for one task per service the ALB, ECS and log metrics are enough. Revisit with step 7 alarms.
  name = var.project

  setting {
    name  = "containerInsights"
    value = "disabled"
  }
}

# Fargate Spot costs about 70% less. ECS gives two minutes' notice before
# reclaiming a task and starts a replacement; for a demo that's fine.
resource "aws_ecs_cluster_capacity_providers" "main" {
  cluster_name       = aws_ecs_cluster.main.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
}

resource "aws_cloudwatch_log_group" "service" {
  #checkov:skip=CKV_AWS_338:30 days of container logs is enough for this project; longer retention costs more and adds no review.
  for_each          = toset(["web", "api"])
  name              = "/${var.project}/ecs/${each.key}"
  retention_in_days = 30
  kms_key_id        = var.kms_key_arn
}

# ---------- Routing on the edge load balancer ----------
# Two target groups per service: ECS starts the new revision in the other
# one, then moves the listener rule to it (blue/green).
locals {
  target_groups = {
    web-blue  = { service = "web", port = 8080 }
    web-green = { service = "web", port = 8080 }
    api-blue  = { service = "api", port = 8000 }
    api-green = { service = "api", port = 8000 }
  }
}

resource "aws_lb_target_group" "app" {
  #checkov:skip=CKV_AWS_378:Load balancer to task traffic stays in the private subnets, and the task security groups accept it only from the load balancer. ALBs don't validate target certificates, so TLS here would add certificate handling to every container without stopping an attacker who is already inside the VPC.
  for_each             = local.target_groups
  name                 = "${var.project}-${each.key}"
  vpc_id               = data.aws_vpc.main.id
  target_type          = "ip"
  protocol             = "HTTP"
  port                 = each.value.port
  deregistration_delay = 30

  health_check {
    path                = "/healthz"
    protocol            = "HTTP"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

# Requests for the app's name: /api/* to the API, everything else to the
# web container. Any other name still hits the listener's 404 (infra/edge).
locals {
  rules = {
    api = { priority = 10, paths = ["/api/*"], target = "api-blue" }
    web = { priority = 20, paths = ["/*"], target = "web-blue" }
  }
}

resource "aws_lb_listener_rule" "app" {
  for_each     = local.rules
  listener_arn = data.aws_lb_listener.https.arn
  priority     = each.value.priority

  condition {
    host_header {
      values = [local.app_fqdn]
    }
  }
  condition {
    path_pattern {
      values = each.value.paths
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app[each.value.target].arn
  }

  # ECS moves the rule between the blue and green target groups on every
  # deployment. Terraform must not move it back.
  lifecycle {
    ignore_changes = [action]
  }
}

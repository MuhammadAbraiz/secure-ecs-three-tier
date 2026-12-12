output "cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "services" {
  value = { for k, s in aws_ecs_service.app : k => s.name }
}

output "task_definitions" {
  value = { for k, t in aws_ecs_task_definition.app : k => t.arn }
}

output "signature_check_function" {
  value = data.aws_lambda_function.signature_check.function_name
}

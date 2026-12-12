output "state_bucket" {
  value = aws_s3_bucket.state.id
}

output "kms_key_arn" {
  value = aws_kms_key.main.arn
}

output "plan_pr_role_arn" {
  value = aws_iam_role.plan_pr.arn
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}

output "workload_boundary_arn" {
  value = aws_iam_policy.workload_boundary.arn
}

output "ecr_repositories" {
  value = { for k, r in aws_ecr_repository.app : k => r.repository_url }
}

output "hosted_zone_id" {
  value = aws_route53_zone.public.zone_id
}

# Set these four at the registrar.
output "name_servers" {
  value = aws_route53_zone.public.name_servers
}

output "images_role_arn" {
  value = aws_iam_role.images.arn
}

output "signing_profile_arn" {
  value = aws_signer_signing_profile.images.arn
}

output "waf_log_group_arn" {
  value = aws_cloudwatch_log_group.waf.arn
}

output "alb_logs_bucket" {
  value = aws_s3_bucket.alb_logs.id
}

output "jwks_bucket" {
  value = aws_s3_bucket.jwks.id
}

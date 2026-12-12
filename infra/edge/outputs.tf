output "alb_arn" {
  value = aws_lb.edge.arn
}

output "alb_security_group_id" {
  value = aws_security_group.alb.id
}

output "https_listener_arn" {
  value = aws_lb_listener.https.arn
}

output "app_listener_rule_arn" {
  value = aws_lb_listener_rule.app.arn
}

output "web_acl_arn" {
  value = aws_wafv2_web_acl.edge.arn
}

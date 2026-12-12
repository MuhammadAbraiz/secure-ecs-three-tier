# ---------- Security group ----------
# Separate rule resources, so Terraform never fights inline rules. No egress
# rule yet: with no targets the load balancer has nowhere to send traffic.
# Step 5 adds egress to the app tasks' security group only.
resource "aws_security_group" "alb" {
  # Once the group exists, plans show its live rules on the group too, so
  # the port 80 decision is recorded here as well as on the rule.
  #checkov:skip=CKV_AWS_260:Port 80 only answers with a 301 to HTTPS (aws_lb_listener.http). Closing it would make typed http:// links fail instead of upgrading.
  name        = "${var.project}-alb"
  description = "Public load balancer: HTTPS in, and HTTP in only to redirect"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-alb" }
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS from the internet"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  #checkov:skip=CKV_AWS_260:Port 80 only answers with a 301 to HTTPS (listener below). Closing it would make typed http:// links fail instead of upgrading.
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from the internet, redirected to HTTPS"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

# ---------- Load balancer ----------
resource "aws_lb" "edge" {
  #checkov:skip=CKV2_AWS_76:Log4j is covered by AWSManagedRulesKnownBadInputsRuleSet in waf.tf. This check also demands AWSManagedRulesAnonymousIpList, which blocks VPN, Tor and hosting-provider IPs, so readers on a VPN could not use the demo. MFA and the per-IP rate limit cover abuse.
  #checkov:skip=CKV_AWS_150:Deletion protection would block the nightly teardown that keeps this project cheap. The pipeline is the only writer, and every apply is reviewed.
  name               = "${var.project}-edge"
  load_balancer_type = "application"
  internal           = false
  ip_address_type    = "ipv4"
  subnets            = data.aws_subnets.public.ids
  security_groups    = [aws_security_group.alb.id]

  # Drop requests with header names that aren't valid HTTP, and refuse
  # ambiguous requests that could smuggle a second request past the WAF.
  drop_invalid_header_fields = true
  desync_mitigation_mode     = "strictest"
  # If WAF can't inspect a request, the request fails instead of passing.
  enable_waf_fail_open       = false
  enable_http2               = true
  idle_timeout               = 60
  xff_header_processing_mode = "append"
  enable_deletion_protection = false

  access_logs {
    bucket  = local.alb_logs
    prefix  = "alb"
    enabled = true
  }
}

# ---------- Listeners ----------
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.edge.arn
  port              = 443
  protocol          = "HTTPS"
  # Recommended by the ELB guide: TLS 1.3 and 1.2, forward secrecy only,
  # hybrid post-quantum key exchange. The apply role refuses any other.
  ssl_policy      = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn = data.aws_acm_certificate.app.arn

  # Set on every response, including the load balancer's own (404, 503).
  # nginx sends the CSP; it knows the Cognito domain.
  routing_http_response_server_enabled                         = false
  routing_http_response_strict_transport_security_header_value = "max-age=31536000; includeSubDomains"
  routing_http_response_x_content_type_options_header_value    = "nosniff"
  routing_http_response_x_frame_options_header_value           = "DENY"

  # Anything not addressed to the app's name (scanners hitting the IP or
  # the AWS DNS name) gets a plain 404.
  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      status_code  = "404"
      message_body = "Not found"
    }
  }
}

# Step 5 turns this into a forward to the app tasks.
resource "aws_lb_listener_rule" "app" {
  listener_arn = aws_lb_listener.https.arn
  priority     = 10

  condition {
    host_header {
      values = [local.app_fqdn]
    }
  }

  action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      status_code  = "503"
      message_body = "The app is not deployed yet."
    }
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.edge.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      protocol    = "HTTPS"
      port        = "443"
      status_code = "HTTP_301"
    }
  }
}

# ---------- DNS ----------
resource "aws_route53_record" "app" {
  zone_id = var.hosted_zone_id
  name    = local.app_fqdn
  type    = "A"

  alias {
    name                   = aws_lb.edge.dns_name
    zone_id                = aws_lb.edge.zone_id
    evaluate_target_health = false
  }
}

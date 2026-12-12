# Regional web ACL in front of the load balancer. AWS managed rule groups
# only; each costs USD 1 a month (prorated hourly), so the set is the
# smallest that covers this app: a JSON API on PostgreSQL behind React.
# Capacity: 25 + 2 + 700 + 200 + 200 = 1,127 WCUs, under the 1,500 included.

locals {
  managed_rule_groups = [
    # Priority order: cheap reputation and rate checks first.
    { priority = 0, name = "AWSManagedRulesAmazonIpReputationList" },
    { priority = 2, name = "AWSManagedRulesCommonRuleSet" },
    { priority = 3, name = "AWSManagedRulesKnownBadInputsRuleSet" },
    { priority = 4, name = "AWSManagedRulesSQLiRuleSet" },
  ]
}

resource "aws_wafv2_web_acl" "edge" {
  name        = "${var.project}-edge"
  description = "Protects the ${var.project} load balancer"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  dynamic "rule" {
    for_each = local.managed_rule_groups
    content {
      name     = rule.value.name
      priority = rule.value.priority

      override_action {
        none {}
      }

      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.value.name
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${var.project}-${rule.value.name}"
        sampled_requests_enabled   = true
      }
    }
  }

  # One IP, too many requests in 5 minutes: blocked until it slows down.
  rule {
    name     = "rate-limit-per-ip"
    priority = 1

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit                 = var.rate_limit_per_5_minutes
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project}-rate-limit-per-ip"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project}-edge"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "edge" {
  resource_arn = aws_lb.edge.arn
  web_acl_arn  = aws_wafv2_web_acl.edge.arn
}

# Only blocked and counted requests are logged: those are the ones to
# review, and allowed traffic would multiply the log bill. Tokens and
# cookies are redacted so the logs never hold a credential.
resource "aws_wafv2_web_acl_logging_configuration" "edge" {
  resource_arn            = aws_wafv2_web_acl.edge.arn
  log_destination_configs = [data.aws_cloudwatch_log_group.waf.arn]

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }

  logging_filter {
    default_behavior = "DROP"

    filter {
      behavior    = "KEEP"
      requirement = "MEETS_ANY"
      condition {
        action_condition {
          action = "BLOCK"
        }
      }
      condition {
        action_condition {
          action = "COUNT"
        }
      }
    }
  }
}

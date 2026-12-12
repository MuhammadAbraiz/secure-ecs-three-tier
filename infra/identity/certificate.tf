data "aws_route53_zone" "public" {
  zone_id = var.hosted_zone_id
}

locals {
  app_fqdn = "${var.app_subdomain}.${data.aws_route53_zone.public.name}"
}

# Public certificate for the app's name, used by the load balancer in
# infra/edge. ACM renews it on its own while the validation record exists.
# The zone's CAA records already allow only amazon.com to issue.
resource "aws_acm_certificate" "app" {
  domain_name       = local.app_fqdn
  validation_method = "DNS"
  # ECDSA P-256: smaller and faster handshakes than RSA 2048, and supported
  # by the TLS 1.3/1.2 policy the listener uses.
  key_algorithm = "EC_prime256v1"

  options {
    certificate_transparency_logging_preference = "ENABLED"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "app_validation" {
  for_each = {
    for o in aws_acm_certificate.app.domain_validation_options : o.domain_name => o
  }

  zone_id         = var.hosted_zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 300
  allow_overwrite = false
}

resource "aws_acm_certificate_validation" "app" {
  certificate_arn         = aws_acm_certificate.app.arn
  validation_record_fqdns = [for r in aws_route53_record.app_validation : r.fqdn]
}

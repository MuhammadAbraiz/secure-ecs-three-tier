# The public hosted zone lives in bootstrap because moving a domain's
# nameservers is a one-time, manual step at the registrar. The domain name is
# only in terraform.tfvars, which git ignores.

locals {
  # Route 53 only writes query logs to log groups whose name starts with this.
  dns_log_group = "/aws/route53/${var.project}-public"
}

resource "aws_route53_zone" "public" {
  #checkov:skip=CKV2_AWS_38:DNSSEC also needs a DS record at the registrar. Deferred until I confirm the registrar accepts one; tracked for step 7.
  name          = var.domain_name
  comment       = "${var.project} public zone"
  force_destroy = false
}

# Only Amazon's CA may issue certificates for the domain, and only ACM in this
# account requests them. Any other CA must refuse (RFC 8659).
resource "aws_route53_record" "caa" {
  zone_id = aws_route53_zone.public.zone_id
  name    = var.domain_name
  type    = "CAA"
  ttl     = 3600
  records = [
    "0 issue \"amazon.com\"",
    "0 issuewild \";\"",
  ]
}

# ---------- DNS query logging ----------
resource "aws_cloudwatch_log_group" "dns" {
  #checkov:skip=CKV_AWS_338:30 days is enough to investigate DNS lookups for this project; longer retention costs more and adds no review.
  name              = local.dns_log_group
  retention_in_days = 30
  kms_key_id        = aws_kms_key.main.arn
}

data "aws_iam_policy_document" "dns_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.dns.arn}:*"]
    principals {
      type        = "Service"
      identifiers = ["route53.amazonaws.com"]
    }
    # Only this account's hosted zones can write here (confused deputy).
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:route53:::hostedzone/*"]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "dns" {
  policy_name     = "${var.project}-route53-query-logs"
  policy_document = data.aws_iam_policy_document.dns_logs.json
}

resource "aws_route53_query_log" "public" {
  zone_id                  = aws_route53_zone.public.zone_id
  cloudwatch_log_group_arn = aws_cloudwatch_log_group.dns.arn
  depends_on               = [aws_cloudwatch_log_resource_policy.dns]
}

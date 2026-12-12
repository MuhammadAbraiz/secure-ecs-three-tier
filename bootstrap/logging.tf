# Log stores for the edge (step 4). They live in bootstrap so the pipeline
# can send logs to them but can never delete them or rewrite their policies.
# Tearing down the load balancer and WAF at night keeps the logs.

locals {
  # AWS WAF only delivers to log groups whose name starts with aws-waf-logs-.
  waf_log_group   = "aws-waf-logs-${var.project}"
  alb_logs_bucket = "${var.project}-alb-logs-${local.account_id}"
  alb_logs_prefix = "alb"
}

# ---------- AWS WAF logs ----------
resource "aws_cloudwatch_log_group" "waf" {
  #checkov:skip=CKV_AWS_338:30 days is enough to tune WAF rules and investigate blocks for this project; longer retention costs more and adds no review.
  name              = local.waf_log_group
  retention_in_days = 30
  kms_key_id        = aws_kms_key.main.arn
}

# Written here, so the pipeline never needs logs:PutResourcePolicy, which is
# account-wide. Shape from "Logs sent to CloudWatch Logs" (vended logs).
data "aws_iam_policy_document" "waf_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.waf.arn}:log-stream:*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:*"]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "waf" {
  policy_name     = "${var.project}-waf-logs"
  policy_document = data.aws_iam_policy_document.waf_logs.json
}

# ---------- Load balancer access logs ----------
resource "aws_s3_bucket" "alb_logs" {
  #checkov:skip=CKV_AWS_145:ALB access logs support only SSE-S3 (Elastic Load Balancing User Guide, "Enable access logs"). SSE-KMS would stop delivery.
  #checkov:skip=CKV_AWS_18:This bucket holds access logs; logging it to another bucket would add a loop of log buckets for no review.
  #checkov:skip=CKV_AWS_144:Single-region project. Versioning keeps deleted or overwritten logs; a replica adds cost, not recovery.
  #checkov:skip=CKV2_AWS_62:Nothing consumes log bucket events.
  bucket        = local.alb_logs_bucket
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "alb_logs" {
  bucket                  = aws_s3_bucket.alb_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "alb_logs" {
  bucket = aws_s3_bucket.alb_logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = 90
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.alb_logs]
}

data "aws_iam_policy_document" "alb_logs" {
  # Current delivery principal from the ELB guide. Only this account's
  # load balancers named taskapp-* may write, and only under the prefix.
  statement {
    sid       = "AllowElbLogDelivery"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.alb_logs.arn}/${local.alb_logs_prefix}/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["logdelivery.elasticloadbalancing.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:loadbalancer/app/${var.project}-*/*"]
    }
  }

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.alb_logs.arn,
      "${aws_s3_bucket.alb_logs.arn}/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "alb_logs" {
  bucket     = aws_s3_bucket.alb_logs.id
  policy     = data.aws_iam_policy_document.alb_logs.json
  depends_on = [aws_s3_bucket_public_access_block.alb_logs]
}

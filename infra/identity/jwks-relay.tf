# Hourly relay that copies the user pool's public JWKS to the bootstrap
# bucket (see app/api/taskapi/jwks_s3.py for why). Lives here with the user
# pool, so it keeps running through edge and app teardowns.

locals {
  relay_name  = "${var.project}-jwks-relay"
  jwks_bucket = "${var.project}-jwks-${data.aws_caller_identity.current.account_id}"
}

data "archive_file" "jwks_relay" {
  type        = "zip"
  source_file = "${path.module}/functions/jwks_relay/handler.py"
  output_path = "${path.module}/.build/jwks_relay.zip"
}

resource "aws_cloudwatch_log_group" "jwks_relay" {
  #checkov:skip=CKV_AWS_338:30 days covers the hourly runs I'd ever look back on; longer costs more and adds no review.
  name              = "/${var.project}/jwks-relay"
  retention_in_days = 30
  kms_key_id        = var.kms_key_arn
}

data "aws_iam_policy_document" "jwks_relay_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "jwks_relay" {
  name                 = local.relay_name
  description          = "Copies the Cognito JWKS to S3 for the API"
  assume_role_policy   = data.aws_iam_policy_document.jwks_relay_trust.json
  permissions_boundary = var.workload_boundary_arn
}

data "aws_iam_policy_document" "jwks_relay" {
  statement {
    sid       = "ReadWriteTheKeySet"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["arn:aws:s3:::${local.jwks_bucket}/jwks.json"]
  }
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.jwks_relay.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "jwks_relay" {
  name   = "relay"
  role   = aws_iam_role.jwks_relay.id
  policy = data.aws_iam_policy_document.jwks_relay.json
}

resource "aws_lambda_function" "jwks_relay" {
  #checkov:skip=CKV_AWS_117:Outside the VPC on purpose: it must reach the public Cognito JWKS endpoint, which a VPC can't reach privately when the pool has a domain. It has no access to anything in the VPC.
  #checkov:skip=CKV_AWS_116:Invoked asynchronously by EventBridge, which retries; the next hourly run tries again, and the API keeps the last good keys. Failure alarms come in step 7.
  #checkov:skip=CKV_AWS_115:New accounts have too little concurrency to reserve any; the function runs once an hour for under a second.
  #checkov:skip=CKV_AWS_173:The environment holds no secrets: a user pool ID, a bucket name and an account ID.
  #checkov:skip=CKV_AWS_272:The code is one reviewed file in this repo, deployed only by the approval-gated pipeline. Lambda code signing needs a separate signing bucket and job; deferred.
  #checkov:skip=CKV_AWS_50:One HTTPS call and one S3 call per run; X-Ray traces would add cost and permissions for nothing to look at.
  function_name    = local.relay_name
  description      = "Copies the Cognito JWKS to S3 for the API"
  role             = aws_iam_role.jwks_relay.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.jwks_relay.output_path
  source_code_hash = data.archive_file.jwks_relay.output_base64sha256
  memory_size      = 128
  timeout          = 15

  environment {
    variables = {
      USER_POOL_ID      = aws_cognito_user_pool.main.id
      JWKS_BUCKET       = local.jwks_bucket
      JWKS_BUCKET_OWNER = data.aws_caller_identity.current.account_id
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.jwks_relay.name
  }

  depends_on = [aws_iam_role_policy.jwks_relay]
}

resource "aws_cloudwatch_event_rule" "jwks_relay" {
  name                = local.relay_name
  description         = "Refresh the JWKS copy every hour"
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_target" "jwks_relay" {
  rule = aws_cloudwatch_event_rule.jwks_relay.name
  arn  = aws_lambda_function.jwks_relay.arn
}

# Only this rule may invoke the function.
resource "aws_lambda_permission" "jwks_relay" {
  statement_id   = "AllowHourlyRule"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.jwks_relay.function_name
  principal      = "events.amazonaws.com"
  source_arn     = aws_cloudwatch_event_rule.jwks_relay.arn
  source_account = data.aws_caller_identity.current.account_id
}

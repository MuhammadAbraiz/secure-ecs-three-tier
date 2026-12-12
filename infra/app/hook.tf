# The PRE_SCALE_UP hook that refuses unsigned images (see the handler).

locals {
  hook_name = "${var.project}-signature-check"
}

data "archive_file" "signature_check" {
  type        = "zip"
  source_file = "${path.module}/functions/signature_check/handler.py"
  output_path = "${path.module}/.build/signature_check.zip"
}

resource "aws_cloudwatch_log_group" "signature_check" {
  #checkov:skip=CKV_AWS_338:30 days covers the deploys I'd look back on; longer costs more and adds no review.
  name              = "/${var.project}/signature-check"
  retention_in_days = 30
  kms_key_id        = var.kms_key_arn
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "signature_check" {
  name                 = local.hook_name
  description          = "Checks image signatures before ECS starts tasks"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.workload_boundary_arn
}

data "aws_iam_policy_document" "signature_check" {
  statement {
    sid     = "ReadServiceRevisions"
    actions = ["ecs:DescribeServiceRevisions"]
    # Authorized against the service ARN, not the revision ARN.
    resources = [
      "arn:aws:ecs:${var.region}:${local.account_id}:service/${var.project}/*",
      "arn:aws:ecs:${var.region}:${local.account_id}:service-revision/${var.project}/*",
    ]
  }
  # Before tasks launch, the revision lists no resolved images; the hook
  # reads the digests pinned in the task definition instead. No resource
  # or condition is supported for this read-only call.
  statement {
    sid       = "ReadTaskDefinitions"
    actions   = ["ecs:DescribeTaskDefinition"]
    resources = ["*"]
  }
  statement {
    sid       = "ReadSigningStatus"
    actions   = ["ecr:DescribeImageSigningStatus"]
    resources = values(local.repos)
  }
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.signature_check.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "signature_check" {
  name   = "check"
  role   = aws_iam_role.signature_check.id
  policy = data.aws_iam_policy_document.signature_check.json
}

resource "aws_lambda_function" "signature_check" {
  #checkov:skip=CKV_AWS_117:It calls only the ECS and ECR APIs and reaches nothing in the VPC; inside the VPC it would need two more interface endpoints for no gain.
  #checkov:skip=CKV_AWS_116:ECS invokes it synchronously and rolls the deployment back on any failure; there is no event to retry.
  #checkov:skip=CKV_AWS_115:New accounts have too little concurrency to reserve any; it runs once per deployment.
  #checkov:skip=CKV_AWS_173:The environment holds no secrets: an account ID, a signing profile ARN and a repository prefix.
  #checkov:skip=CKV_AWS_272:The code is one reviewed file in this repo, deployed only by the approval-gated pipeline. Lambda code signing needs a separate signing bucket and job; deferred.
  #checkov:skip=CKV_AWS_50:Two API calls per image; X-Ray traces would add cost and permissions for nothing to look at.
  function_name    = local.hook_name
  description      = "Refuses unsigned images before ECS starts tasks"
  role             = aws_iam_role.signature_check.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.signature_check.output_path
  source_code_hash = data.archive_file.signature_check.output_base64sha256
  memory_size      = 128
  timeout          = 30

  environment {
    variables = {
      ACCOUNT_ID          = local.account_id
      SIGNING_PROFILE_ARN = data.aws_signer_signing_profile.images.arn
      REPOSITORY_PREFIX   = "${var.project}/"
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.signature_check.name
  }

  depends_on = [aws_iam_role_policy.signature_check]
}

# IAM changes take a few seconds to reach every endpoint. When the hook's
# permissions change, the services (which redeploy through the hook) wait,
# so the first call isn't refused with the old policy.
resource "time_sleep" "hook_permissions" {
  create_duration = "30s"
  triggers = {
    policy = aws_iam_role_policy.signature_check.policy
  }
}

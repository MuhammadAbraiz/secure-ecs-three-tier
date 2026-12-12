# The PRE_SCALE_UP hook that refuses images whose signature doesn't verify
# (see functions/signature_check/handler.py).
#
# It lives here, not in infra/app, so the pipeline that deploys the app can't
# change the check that gates its own deployments: the apply role is denied
# every write to this function, its role and its log group (guards.tf).
#
# Build the package before applying the bootstrap:
#   python scripts/build-signature-check.py

locals {
  hook_name = "${var.project}-signature-check"
}

data "archive_file" "signature_check" {
  type        = "zip"
  source_dir  = "${path.module}/.build/signature_check"
  output_path = "${path.module}/.build/signature_check.zip"
}

resource "aws_cloudwatch_log_group" "signature_check" {
  #checkov:skip=CKV_AWS_338:30 days covers the deploys I'd look back on; longer costs more and adds no review.
  name              = "${local.log_prefix}signature-check"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.main.arn
}

data "aws_iam_policy_document" "signature_check_trust" {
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
  description          = "Verifies image signatures before ECS starts a new revision"
  assume_role_policy   = data.aws_iam_policy_document.signature_check_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "signature_check" {
  statement {
    sid     = "ReadServiceRevisions"
    actions = ["ecs:DescribeServiceRevisions"]
    # Authorized against the service ARN, not the revision ARN.
    resources = [
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:service/${var.project}/*",
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:service-revision/${var.project}/*",
    ]
  }
  # Before tasks launch, the revision lists no resolved images; the hook
  # reads the digests pinned in the task definition instead. No resource or
  # condition is supported for this read-only call.
  statement {
    sid       = "ReadTaskDefinitions"
    actions   = ["ecs:DescribeTaskDefinition"]
    resources = ["*"]
  }
  # Find the Notation signatures that point at an image and fetch them.
  statement {
    sid       = "ReadSignatures"
    actions   = ["ecr:DescribeImages", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [for r in aws_ecr_repository.app : r.arn]
  }
  statement {
    sid       = "DecryptRepositoryLayers"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.main.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ecr.${var.region}.amazonaws.com"]
    }
  }
  # Ask Signer whether the profile, the job or a certificate was revoked.
  statement {
    sid     = "CheckRevocation"
    actions = ["signer:GetRevocationStatus"]
    resources = [
      aws_signer_signing_profile.images.arn,
      "${aws_signer_signing_profile.images.arn}/*",
      "arn:${local.partition}:signer:${var.region}:${local.account_id}:/signing-jobs/*",
    ]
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
  #checkov:skip=CKV_AWS_117:It calls only AWS APIs and reaches nothing in the VPC; inside the VPC it would need ECR, Signer and S3 endpoints for no gain.
  #checkov:skip=CKV_AWS_116:ECS invokes it synchronously and rolls the deployment back on any failure; there is no event to retry.
  #checkov:skip=CKV_AWS_115:New accounts have too little concurrency to reserve any; it runs once per deployment.
  #checkov:skip=CKV_AWS_173:The environment holds no secrets: an account ID, a signing profile ARN and a repository prefix.
  #checkov:skip=CKV_AWS_272:Only I apply the bootstrap, from a reviewed commit with hash-pinned dependencies; Lambda code signing would add a second signing profile and bucket to protect the same path.
  #checkov:skip=CKV_AWS_50:A few API calls per image; X-Ray traces would add cost and permissions for nothing to look at.
  function_name    = local.hook_name
  description      = "Refuses images whose signature doesn't verify, before ECS starts them"
  role             = aws_iam_role.signature_check.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.signature_check.output_path
  source_code_hash = data.archive_file.signature_check.output_base64sha256
  memory_size      = 256
  timeout          = 60

  environment {
    variables = {
      ACCOUNT_ID          = local.account_id
      SIGNING_PROFILE_ARN = aws_signer_signing_profile.images.arn
      REPOSITORY_PREFIX   = "${var.project}/"
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.signature_check.name
  }

  depends_on = [aws_iam_role_policy.signature_check]
}

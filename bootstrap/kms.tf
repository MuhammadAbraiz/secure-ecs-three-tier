locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  # Every log group the project creates lives under this prefix, so the key
  # policy below can name them without a wildcard on the account.
  log_prefix = "/${var.project}/"
}

# One customer managed key for the project. Separate keys per service would
# add USD 1 a month each and no isolation that IAM does not already give here.
resource "aws_kms_key" "main" {
  description             = "${var.project}: state, ECR, logs, RDS, S3, secrets"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "main" {
  name          = "alias/${var.project}"
  target_key_id = aws_kms_key.main.key_id
}

data "aws_iam_policy_document" "kms" {
  #checkov:skip=CKV_AWS_109:A key policy's "*" resource means this key only. The root statement is the AWS default that hands control to IAM.
  #checkov:skip=CKV_AWS_111:Same as above: the scope is this one key, and IAM policies decide who uses it.
  #checkov:skip=CKV_AWS_356:Same as above: "*" in a key policy cannot reach any other resource.

  # Lets IAM policies in this account grant use of the key. Without it the
  # key can only be managed through this policy.
  statement {
    sid       = "EnableIamPolicies"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  # CloudWatch Logs encrypts log groups with the key only for this project's
  # log groups, checked through the encryption context.
  statement {
    sid = "CloudWatchLogsForProjectLogGroups"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      # The encryption context value is a string (Access Analyzer TYPE_MISMATCH).
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values = [
        "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:${local.log_prefix}*",
        "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:/aws/route53/${var.project}-*",
        "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:aws-waf-logs-${var.project}",
        # RDS exports PostgreSQL logs to a group name it chooses.
        "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:/aws/rds/instance/${var.project}-*",
      ]
    }
  }
}

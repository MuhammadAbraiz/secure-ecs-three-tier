# Refreshing state touches dozens of services, so the plan role starts from the
# AWS managed ReadOnlyAccess policy and then denies the reads that return data
# instead of configuration. A pull request can see how things are set up,
# never what is stored in them.
resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

# Shared by the plan and apply roles: both attach ReadOnlyAccess, and neither
# needs to read what is stored in a service, only how it is configured.
data "aws_iam_policy_document" "deny_data_reads" {
  statement {
    sid    = "DenyDataReads"
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter*",
      "dynamodb:GetItem",
      "dynamodb:BatchGetItem",
      "dynamodb:Query",
      "dynamodb:Scan",
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
      "logs:StartQuery",
      "rds-data:ExecuteStatement",
      "sqs:ReceiveMessage",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy_attachment" "plan_pr_readonly" {
  role       = aws_iam_role.plan_pr.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

# Shared by both plan roles: read the state, nothing else in S3, one region.
data "aws_iam_policy_document" "plan_read" {
  source_policy_documents = [data.aws_iam_policy_document.deny_data_reads.json]

  statement {
    sid       = "StateList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn]
  }

  statement {
    sid       = "ReadState"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.state.arn}/state/*"]
  }

  statement {
    sid       = "UseProjectKeyForState"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.main.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.region}.amazonaws.com"]
    }
  }

  # S3 reads are denied everywhere except the state objects above.
  statement {
    sid           = "DenyObjectReadsOutsideState"
    effect        = "Deny"
    actions       = ["s3:GetObject", "s3:GetObjectVersion"]
    not_resources = ["${aws_s3_bucket.state.arn}/state/*"]
  }

  statement {
    sid       = "DenyOtherRegions"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = [var.region]
    }
    # Global services such as IAM are reported as us-east-1, so this deny
    # does not block them while the project stays in us-east-1.
  }
}

# Pull requests: read only. The workflow runs `terraform plan -lock=false`,
# so a PR can't take the lock, and it can't write a saved plan that the
# approved apply job would later run.
data "aws_iam_policy_document" "plan_pr" {
  source_policy_documents = [data.aws_iam_policy_document.plan_read.json]

  statement {
    sid       = "DenyAllS3Writes"
    effect    = "Deny"
    actions   = ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "plan_pr" {
  name   = "plan-pr"
  role   = aws_iam_role.plan_pr.id
  policy = data.aws_iam_policy_document.plan_pr.json
}

# main only: takes the lock and uploads the plan the apply job will run.
data "aws_iam_policy_document" "plan" {
  source_policy_documents = [data.aws_iam_policy_document.plan_read.json]

  # Takes the lock but can never overwrite the state itself.
  statement {
    sid       = "LockFileOnly"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.state.arn}/state/*.tflock"]
  }

  # Uploads plans for the apply job but cannot read them back.
  statement {
    sid       = "UploadSavedPlans"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.state.arn}/${local.plans_prefix}*"]
  }
}

resource "aws_iam_role_policy" "plan" {
  name   = "plan"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.plan.json
}

# Applies the SQL migrations in app/api/sql during every apply that changes
# them, then checks roles, grants and row-level security
# (functions/db_migrate/handler.py). A failed migration or check fails the
# apply. build.sh puts the handler, the pinned driver, the SQL files and the
# RDS certificate bundle in .build/ before the plan.

locals {
  migrate_name = "${var.project}-db-migrate"
  sql_files    = fileset("${path.module}/../../app/api/sql", "*.sql")
}

data "archive_file" "migrate" {
  type        = "zip"
  source_dir  = "${path.module}/.build/db_migrate"
  output_path = "${path.module}/.build/db_migrate.zip"
}

resource "aws_cloudwatch_log_group" "migrate" {
  #checkov:skip=CKV_AWS_338:30 days covers the deploys I'd look back on; longer costs more and adds no review.
  name              = "/${var.project}/db-migrate"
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

resource "aws_iam_role" "migrate" {
  name                 = local.migrate_name
  description          = "Applies database migrations during deploys"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.workload_boundary_arn
}

data "aws_iam_policy_document" "migrate" {
  #checkov:skip=CKV_AWS_111:Only LambdaVpcInterfaces is unscoped: Lambda checks those network interface actions against "*" (see that statement).
  #checkov:skip=CKV_AWS_356:Same statement and reason as CKV_AWS_111.
  statement {
    sid       = "ReadMasterSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_db_instance.main.master_user_secret[0].secret_arn]
  }

  # The secret is encrypted with the project key.
  statement {
    sid       = "DecryptMasterSecret"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }

  # The actions of AWSLambdaVPCAccessExecutionRole, on "*". Lambda checks the
  # role against resource "*" when the function is created and refuses
  # scoped ARNs (the first deploy did). The function's vpc_config decides
  # the subnets and security group. The boundary denies these actions to the
  # function's own code (Step6NotFromFunctionCode), so only Lambda can use them.
  statement {
    sid = "LambdaVpcInterfaces"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DeleteNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeSubnets",
      "ec2:AssignPrivateIpAddresses",
      "ec2:UnassignPrivateIpAddresses",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.migrate.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "migrate" {
  #checkov:skip=CKV_AWS_290:Only LambdaVpcInterfaces is unscoped: Lambda checks those network interface actions against "*" (see that statement).
  #checkov:skip=CKV_AWS_355:Same statement and reason as CKV_AWS_290.
  name   = "migrate"
  role   = aws_iam_role.migrate.id
  policy = data.aws_iam_policy_document.migrate.json
}

resource "aws_lambda_function" "migrate" {
  #checkov:skip=CKV_AWS_116:Terraform invokes it synchronously during apply and fails the apply on any error; there is no event to retry.
  #checkov:skip=CKV_AWS_115:New accounts have too little concurrency to reserve any; it runs once per deploy that changes the SQL.
  #checkov:skip=CKV_AWS_272:The code is one reviewed file in this repo, deployed only by the approval-gated pipeline. Lambda code signing needs a separate signing bucket and job; deferred.
  #checkov:skip=CKV_AWS_50:A handful of SQL statements per deploy; X-Ray traces would add cost and permissions for nothing to look at.
  #checkov:skip=CKV_AWS_173:The environment holds no secrets: the secret's ARN (not its value), a host name, a port and a database name. A customer key here would need a Lambda key grant for nothing to protect.
  function_name    = local.migrate_name
  description      = "Applies database migrations and checks roles and row-level security"
  role             = aws_iam_role.migrate.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.migrate.output_path
  source_code_hash = data.archive_file.migrate.output_base64sha256
  memory_size      = 256
  timeout          = 120

  vpc_config {
    subnet_ids         = data.aws_subnets.private.ids
    security_group_ids = [aws_security_group.migrate.id]
  }

  environment {
    variables = {
      MASTER_SECRET_ARN = aws_db_instance.main.master_user_secret[0].secret_arn
      DB_HOST           = aws_db_instance.main.address
      DB_PORT           = tostring(aws_db_instance.main.port)
      DB_NAME           = aws_db_instance.main.db_name
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.migrate.name
  }

  depends_on = [aws_iam_role_policy.migrate]
}

# IAM changes take a few seconds to reach every endpoint, so the first call
# isn't refused with the old policy.
resource "time_sleep" "migrate_permissions" {
  create_duration = "30s"
  triggers = {
    policy = aws_iam_role_policy.migrate.policy
  }
}

resource "aws_lambda_invocation" "migrate" {
  function_name = aws_lambda_function.migrate.function_name
  input         = jsonencode({})

  # Runs again when a migration file or the handler changes. Re-running is
  # safe: roles are idempotent and applied files are skipped.
  triggers = {
    sql     = sha256(join("", [for f in local.sql_files : filesha256("${path.module}/../../app/api/sql/${f}")]))
    handler = filesha256("${path.module}/functions/db_migrate/handler.py")
  }

  depends_on = [
    time_sleep.migrate_permissions,
    aws_vpc_endpoint.secretsmanager,
    aws_vpc_security_group_ingress_rule.db_from_migrate,
    aws_vpc_security_group_egress_rule.migrate_to_db,
    aws_vpc_security_group_egress_rule.migrate_to_secrets,
    aws_vpc_security_group_ingress_rule.secrets_from_migrate,
  ]
}

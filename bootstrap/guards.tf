# Deny-only guard rails on the apply role, for things the pipeline must never
# change even in an approved plan. A separate managed policy, so the inline
# policy and the step policies stay under IAM's size limits.

# The route tables that must never get a route out: the private one (tasks)
# and the isolated one (database). Looked up by name, so this needs the
# network stack to exist; on a first bootstrap they are empty and the guard
# is added on the next bootstrap apply.
data "aws_route_tables" "no_route_out" {
  filter {
    name   = "tag:Name"
    values = ["${var.project}-private", "${var.project}-isolated"]
  }
}

locals {
  no_route_out_tables = [
    for id in data.aws_route_tables.no_route_out.ids :
    "arn:${local.partition}:ec2:${var.region}:${local.account_id}:route-table/${id}"
  ]
}

data "aws_iam_policy_document" "apply_guards" {
  # The signature check gates every deployment, so the deployer can't touch it.
  statement {
    sid    = "KeepSignatureCheckFunction"
    effect = "Deny"
    actions = [
      "lambda:CreateFunction",
      "lambda:DeleteFunction",
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:PublishVersion",
      "lambda:CreateAlias",
      "lambda:UpdateAlias",
      "lambda:DeleteAlias",
      "lambda:AddPermission",
      "lambda:RemovePermission",
      "lambda:PutFunctionConcurrency",
      "lambda:DeleteFunctionConcurrency",
      "lambda:PutFunctionCodeSigningConfig",
      "lambda:DeleteFunctionCodeSigningConfig",
      "lambda:TagResource",
      "lambda:UntagResource",
    ]
    resources = [
      aws_lambda_function.signature_check.arn,
      "${aws_lambda_function.signature_check.arn}:*",
    ]
  }

  statement {
    sid       = "KeepSignatureCheckRole"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = [aws_iam_role.signature_check.arn]
  }

  statement {
    sid    = "KeepSignatureCheckLogs"
    effect = "Deny"
    actions = [
      "logs:DeleteLogGroup",
      "logs:PutRetentionPolicy",
      "logs:DeleteRetentionPolicy",
      "logs:AssociateKmsKey",
      "logs:DisassociateKmsKey",
      "logs:DeleteLogStream",
    ]
    resources = [
      aws_cloudwatch_log_group.signature_check.arn,
      "${aws_cloudwatch_log_group.signature_check.arn}:*",
    ]
  }

  # The tasks and the database have no route out. An approved plan can't
  # add one, replace one, or move their subnets to another route table.
  # Changing that means changing this policy first, from the bootstrap.
  dynamic "statement" {
    for_each = length(local.no_route_out_tables) > 0 ? [1] : []
    content {
      sid    = "KeepPrivateAndIsolatedRoutesClosed"
      effect = "Deny"
      actions = [
        "ec2:CreateRoute",
        "ec2:ReplaceRoute",
        "ec2:DisassociateRouteTable",
        "ec2:ReplaceRouteTableAssociation",
        "ec2:DeleteRouteTable",
      ]
      resources = local.no_route_out_tables
    }
  }
}

resource "aws_iam_policy" "apply_guards" {
  name        = "${var.project}-apply-guards"
  description = "Things the apply role may never change: the signature check and the closed route tables"
  policy      = data.aws_iam_policy_document.apply_guards.json
}

resource "aws_iam_role_policy_attachment" "apply_guards" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_guards.arn
}

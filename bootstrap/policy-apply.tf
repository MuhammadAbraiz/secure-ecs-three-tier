locals {
  role_prefix_arn = "arn:${local.partition}:iam::${local.account_id}:role/${var.project}-*"
}

# The apply role grows one milestone at a time. Each statement names the step
# that needed it, so the article can show exactly why every action is here.
data "aws_iam_policy_document" "apply" {
  #checkov:skip=CKV_AWS_111:EC2 networking creates cannot name an ARN that does not exist yet. Scoped by the region deny, the other-project tag guard and the action list.
  source_policy_documents = [data.aws_iam_policy_document.deny_data_reads.json]

  statement {
    sid           = "DenyObjectReadsOutsideStateAndPlans"
    effect        = "Deny"
    actions       = ["s3:GetObject", "s3:GetObjectVersion"]
    not_resources = ["${aws_s3_bucket.state.arn}/state/*", "${aws_s3_bucket.state.arn}/${local.plans_prefix}*"]
  }

  # ---------- Terraform state and saved plans ----------
  statement {
    sid       = "StateList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn]
  }

  statement {
    sid       = "StateReadWrite"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.state.arn}/state/*"]
  }

  # Reads the plan the plan job stored; cannot write or replace it.
  statement {
    sid       = "ReadSavedPlans"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.state.arn}/${local.plans_prefix}*"]
  }

  statement {
    sid = "UseProjectKey"
    actions = [
      "kms:Decrypt",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.main.arn]
  }

  # ---------- Step 1: network ----------
  # These EC2 networking actions either have no resource-level permissions or
  # create resources whose ARN does not exist yet. The region deny below and
  # the tag guard keep them inside this project.
  statement {
    sid = "Step1Network"
    actions = [
      "ec2:CreateVpc",
      "ec2:DeleteVpc",
      "ec2:ModifyVpcAttribute",
      "ec2:CreateSubnet",
      "ec2:DeleteSubnet",
      "ec2:ModifySubnetAttribute",
      "ec2:CreateInternetGateway",
      "ec2:DeleteInternetGateway",
      "ec2:AttachInternetGateway",
      "ec2:DetachInternetGateway",
      "ec2:CreateRouteTable",
      "ec2:DeleteRouteTable",
      "ec2:CreateRoute",
      "ec2:DeleteRoute",
      "ec2:AssociateRouteTable",
      "ec2:DisassociateRouteTable",
      "ec2:CreateSecurityGroup",
      "ec2:DeleteSecurityGroup",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:ModifySecurityGroupRules",
      "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "ec2:CreateNetworkAcl",
      "ec2:DeleteNetworkAcl",
      "ec2:CreateNetworkAclEntry",
      "ec2:DeleteNetworkAclEntry",
      "ec2:ReplaceNetworkAclEntry",
      "ec2:ReplaceNetworkAclAssociation",
      "ec2:CreateVpcEndpoint",
      "ec2:DeleteVpcEndpoints",
      "ec2:ModifyVpcEndpoint",
      "ec2:CreateFlowLogs",
      "ec2:DeleteFlowLogs",
      "ec2:CreateTags",
      "ec2:DeleteTags",
    ]
    resources = ["*"]
  }

  # Refuse to change or delete anything tagged as another project's.
  statement {
    sid       = "GuardOtherProjects"
    effect    = "Deny"
    actions   = ["ec2:Delete*", "ec2:Modify*", "ec2:Revoke*", "ec2:Disassociate*", "ec2:Detach*", "ec2:Replace*", "ec2:CreateTags"]
    resources = ["*"]
    # Access Analyzer: EC2 evaluates its own ec2:ResourceTag key for these
    # actions; a Deny on aws:ResourceTag would not apply to every one of them.
    condition {
      test     = "StringNotEquals"
      variable = "ec2:ResourceTag/Project"
      values   = [var.project]
    }
    condition {
      test     = "Null"
      variable = "ec2:ResourceTag/Project"
      values   = ["false"]
    }
  }

  statement {
    sid = "Step1ProjectLogGroups"
    actions = [
      "logs:CreateLogGroup",
      "logs:DeleteLogGroup",
      "logs:PutRetentionPolicy",
      "logs:DeleteRetentionPolicy",
      "logs:AssociateKmsKey",
      "logs:DisassociateKmsKey",
      "logs:TagResource",
      "logs:UntagResource",
      "logs:ListTagsForResource",
    ]
    resources = [
      "arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:${local.log_prefix}*",
    ]
  }

  # ---------- IAM: only project roles, only with the boundary ----------
  statement {
    sid       = "CreateBoundedRoles"
    actions   = ["iam:CreateRole", "iam:PutRolePolicy", "iam:DetachRolePolicy"]
    resources = [local.role_prefix_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [aws_iam_policy.workload_boundary.arn]
    }
  }

  statement {
    sid = "ManageProjectRoles"
    actions = [
      "iam:DeleteRole",
      "iam:DeleteRolePolicy",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:UpdateRoleDescription",
      "iam:ListInstanceProfilesForRole",
    ]
    resources = [local.role_prefix_arn]
  }

  # Project roles may be handed only to these services: flow logs (step 1),
  # Lambda, ECS tasks and the ECS service scheduler (step 5).
  statement {
    sid       = "PassRolesToServices"
    actions   = ["iam:PassRole"]
    resources = [local.role_prefix_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values = [
        "vpc-flow-logs.amazonaws.com",
        "lambda.amazonaws.com",
        "ecs-tasks.amazonaws.com",
        "ecs.amazonaws.com",
      ]
    }
  }

  # The pipeline can never loosen its own guard rails.
  statement {
    sid    = "KeepGuardRails"
    effect = "Deny"
    actions = [
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
      "iam:CreatePolicyVersion",
      "iam:SetDefaultPolicyVersion",
      "iam:DeletePolicy",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "DenyBootstrapRoles"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = [aws_iam_role.plan_pr.arn, aws_iam_role.plan.arn, aws_iam_role.apply.arn, aws_iam_role.images.arn]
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
  }
}

resource "aws_iam_role_policy" "apply" {
  name   = "apply"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.apply.json
}

# Terraform refreshes before it applies, and the apply job reads the same
# configuration the plan job read.
resource "aws_iam_role_policy_attachment" "apply_readonly" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

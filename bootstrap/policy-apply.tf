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

  # ---------- Step 4: certificate, sign-in, load balancer, WAF ----------
  # ACM certificate IDs are random, so the Project tag scopes them.
  statement {
    sid       = "Step4RequestTaggedCertificates"
    actions   = ["acm:RequestCertificate", "acm:AddTagsToCertificate"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [var.project]
    }
  }

  statement {
    sid = "Step4ManageProjectCertificates"
    actions = [
      "acm:DeleteCertificate",
      "acm:UpdateCertificateOptions",
      "acm:AddTagsToCertificate",
      "acm:RemoveTagsFromCertificate",
    ]
    resources = ["arn:${local.partition}:acm:${var.region}:${local.account_id}:certificate/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = [var.project]
    }
  }

  # Only the app's own name and its ACM validation records, in this zone.
  # The apex, CAA and NS records stay out of the pipeline's reach.
  statement {
    sid       = "Step4AppDnsRecords"
    actions   = ["route53:ChangeResourceRecordSets"]
    resources = [aws_route53_zone.public.arn]
    condition {
      test     = "ForAllValues:StringLike"
      variable = "route53:ChangeResourceRecordSetsNormalizedRecordNames"
      values   = ["app.${var.domain_name}", "_*.app.${var.domain_name}"]
    }
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "route53:ChangeResourceRecordSetsRecordTypes"
      values   = ["A", "AAAA", "CNAME"]
    }
  }

  statement {
    sid       = "Step4DnsChangeStatus"
    actions   = ["route53:GetChange"]
    resources = ["arn:${local.partition}:route53:::change/*"]
  }

  # User pool IDs are random, so the Project tag scopes them.
  statement {
    sid       = "Step4CreateTaggedUserPools"
    actions   = ["cognito-idp:CreateUserPool"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [var.project]
    }
  }

  statement {
    sid = "Step4ManageProjectUserPools"
    actions = [
      "cognito-idp:UpdateUserPool",
      "cognito-idp:SetUserPoolMfaConfig",
      "cognito-idp:CreateUserPoolClient",
      "cognito-idp:UpdateUserPoolClient",
      "cognito-idp:DeleteUserPoolClient",
      "cognito-idp:CreateUserPoolDomain",
      "cognito-idp:UpdateUserPoolDomain",
      "cognito-idp:DeleteUserPoolDomain",
      "cognito-idp:CreateManagedLoginBranding",
      "cognito-idp:UpdateManagedLoginBranding",
      "cognito-idp:DeleteManagedLoginBranding",
      "cognito-idp:TagResource",
      "cognito-idp:UntagResource",
    ]
    resources = ["arn:${local.partition}:cognito-idp:${var.region}:${local.account_id}:userpool/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = [var.project]
    }
  }

  # The user directory outlives every teardown. Deleting it is a laptop job.
  statement {
    sid       = "Step4NeverDeleteUserPools"
    effect    = "Deny"
    actions   = ["cognito-idp:DeleteUserPool"]
    resources = ["*"]
  }

  # Load balancer, listener, rule and target group ARNs all carry the name,
  # so the taskapp- prefix scopes every one of them.
  statement {
    sid = "Step4ProjectLoadBalancers"
    actions = [
      "elasticloadbalancing:CreateLoadBalancer",
      "elasticloadbalancing:CreateListener",
      "elasticloadbalancing:CreateRule",
      "elasticloadbalancing:CreateTargetGroup",
      "elasticloadbalancing:AddTags",
      "elasticloadbalancing:RemoveTags",
      "elasticloadbalancing:DeleteLoadBalancer",
      "elasticloadbalancing:DeleteListener",
      "elasticloadbalancing:DeleteRule",
      "elasticloadbalancing:DeleteTargetGroup",
      "elasticloadbalancing:ModifyLoadBalancerAttributes",
      "elasticloadbalancing:ModifyListener",
      "elasticloadbalancing:ModifyListenerAttributes",
      "elasticloadbalancing:ModifyRule",
      "elasticloadbalancing:ModifyTargetGroup",
      "elasticloadbalancing:ModifyTargetGroupAttributes",
      "elasticloadbalancing:SetSecurityGroups",
      "elasticloadbalancing:SetSubnets",
      "elasticloadbalancing:AddListenerCertificates",
      "elasticloadbalancing:RemoveListenerCertificates",
    ]
    resources = [
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:loadbalancer/app/${var.project}-*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:listener/app/${var.project}-*/*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:listener-rule/app/${var.project}-*/*/*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:targetgroup/${var.project}-*/*",
    ]
  }

  # HTTPS listeners get the recommended TLS 1.3/1.2 post-quantum policy or
  # nothing, whatever the Terraform code says. HTTP listeners carry no
  # policy, so the Null check leaves them alone (they only redirect).
  statement {
    sid       = "Step4OnlyStrongTls"
    effect    = "Deny"
    actions   = ["elasticloadbalancing:CreateListener", "elasticloadbalancing:ModifyListener"]
    resources = ["*"]
    # Multi-valued key (Access Analyzer MISSING_QUALIFIER): deny if any value
    # is not the allowed policy.
    condition {
      test     = "ForAnyValue:StringNotEquals"
      variable = "elasticloadbalancing:SecurityPolicy"
      values   = ["ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"]
    }
    condition {
      test     = "Null"
      variable = "elasticloadbalancing:SecurityPolicy"
      values   = ["false"]
    }
  }

  # Regional web ACLs named taskapp-*, the AWS managed rule groups they use,
  # and association with the project's load balancers only.
  statement {
    sid = "Step4ProjectWebAcls"
    actions = [
      "wafv2:CreateWebACL",
      "wafv2:UpdateWebACL",
      "wafv2:DeleteWebACL",
      "wafv2:TagResource",
      "wafv2:UntagResource",
      "wafv2:AssociateWebACL",
      "wafv2:DisassociateWebACL",
      "wafv2:PutLoggingConfiguration",
      "wafv2:DeleteLoggingConfiguration",
    ]
    resources = [
      "arn:${local.partition}:wafv2:${var.region}:${local.account_id}:regional/webacl/${var.project}-*/*",
      "arn:${local.partition}:wafv2:${var.region}:${local.account_id}:regional/managedruleset/*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:loadbalancer/app/${var.project}-*/*",
    ]
  }

  # WAF logs may only go to the log group bootstrap made for them.
  statement {
    sid       = "Step4WafLogsOnlyToProjectGroup"
    effect    = "Deny"
    actions   = ["wafv2:PutLoggingConfiguration"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "wafv2:LogDestinationResource"
      values   = [aws_cloudwatch_log_group.waf.arn]
    }
  }

  # Dependent actions that AssociateWebACL and WAF log delivery call. None of
  # them supports resource-level permissions; the scoped wafv2 actions above
  # decide what they can touch.
  statement {
    sid = "Step4WafDependencies"
    actions = [
      "elasticloadbalancing:SetWebAcl",
      "elasticloadbalancing:CreateWebACLAssociation",
      "elasticloadbalancing:DeleteWebACLAssociation",
      "logs:CreateLogDelivery",
      "logs:DeleteLogDelivery",
      "logs:GetLogDelivery",
      "logs:UpdateLogDelivery",
      "logs:ListLogDeliveries",
    ]
    resources = ["*"]
  }

  # ---------- Step 5: JWKS relay function and its hourly schedule ----------
  statement {
    sid = "Step5ProjectFunctions"
    actions = [
      "lambda:CreateFunction",
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:DeleteFunction",
      "lambda:PublishVersion",
      "lambda:AddPermission",
      "lambda:RemovePermission",
      "lambda:TagResource",
      "lambda:UntagResource",
    ]
    resources = ["arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:${var.project}-*"]
  }

  statement {
    sid = "Step5ProjectSchedules"
    actions = [
      "events:PutRule",
      "events:DeleteRule",
      "events:EnableRule",
      "events:DisableRule",
      "events:PutTargets",
      "events:RemoveTargets",
      "events:TagResource",
      "events:UntagResource",
    ]
    resources = ["arn:${local.partition}:events:${var.region}:${local.account_id}:rule/${var.project}-*"]
  }

  # ---------- IAM: only project roles, only with the boundary ----------
  statement {
    sid       = "CreateBoundedRoles"
    actions   = ["iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy"]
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

  # Project roles may be handed only to these services: flow logs (step 1)
  # and Lambda (step 5).
  statement {
    sid       = "PassRolesToServices"
    actions   = ["iam:PassRole"]
    resources = [local.role_prefix_arn]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["vpc-flow-logs.amazonaws.com", "lambda.amazonaws.com"]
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

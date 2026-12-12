# Step statements for the apply role, kept out of its inline policy because
# IAM caps inline role policies at 10,240 bytes. Customer managed policies
# (6,144 bytes each) attached here, from bootstrap; the pipeline can neither
# edit them (no CreatePolicyVersion) nor attach anything (AttachRolePolicy is
# denied). The region deny and guard rails in the inline policy still apply.

data "aws_iam_policy_document" "apply_step4" {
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

}

resource "aws_iam_policy" "apply_step4" {
  name        = "${var.project}-apply-step4"
  description = "Apply role permissions for step 4 (edge, identity)"
  policy      = data.aws_iam_policy_document.apply_step4.json
}

resource "aws_iam_role_policy_attachment" "apply_step4" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_step4.arn
}

data "aws_iam_policy_document" "apply_step5" {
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

  # ---------- Step 5: ECS cluster, services and task definitions ----------
  statement {
    sid = "Step5ProjectCluster"
    actions = [
      "ecs:CreateCluster",
      "ecs:UpdateCluster",
      "ecs:UpdateClusterSettings",
      "ecs:PutClusterCapacityProviders",
      "ecs:DeleteCluster",
      "ecs:CreateService",
      "ecs:UpdateService",
      "ecs:DeleteService",
      "ecs:TagResource",
      "ecs:UntagResource",
    ]
    resources = [
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:cluster/${var.project}",
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:service/${var.project}/*",
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:task-definition/${var.project}-*:*",
    ]
  }

  # Task definition families named taskapp-*, and they must carry the
  # Project tag.
  statement {
    sid       = "Step5RegisterTaggedTaskDefinitions"
    actions   = ["ecs:RegisterTaskDefinition"]
    resources = ["arn:${local.partition}:ecs:${var.region}:${local.account_id}:task-definition/${var.project}-*:*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestTag/Project"
      values   = [var.project]
    }
  }

  # No privileged containers, whatever the task definition says.
  statement {
    sid       = "Step5NoPrivilegedContainers"
    effect    = "Deny"
    actions   = ["ecs:RegisterTaskDefinition"]
    resources = ["*"]
    # A string key, not a Bool (Access Analyzer TYPE_MISMATCH).
    condition {
      test     = "StringEquals"
      variable = "ecs:privileged"
      values   = ["true"]
    }
  }

  statement {
    sid       = "Step5DeleteProjectTaskDefinitions"
    actions   = ["ecs:DeleteTaskDefinitions"]
    resources = ["arn:${local.partition}:ecs:${var.region}:${local.account_id}:task-definition/${var.project}-*:*"]
  }

  # DeregisterTaskDefinition supports no resource or condition (Service
  # Authorization Reference). Deregistering only marks a revision inactive,
  # and the region deny still applies.
  statement {
    sid       = "Step5DeregisterTaskDefinitions"
    actions   = ["ecs:DeregisterTaskDefinition"]
    resources = ["*"]
  }

  # Roles get inline policies written in this repo, never attached managed
  # policies, so nothing outside the repo can widen them.
  statement {
    sid       = "NoManagedPoliciesOnProjectRoles"
    effect    = "Deny"
    actions   = ["iam:AttachRolePolicy"]
    resources = ["*"]
  }

}

resource "aws_iam_policy" "apply_step5" {
  name        = "${var.project}-apply-step5"
  description = "Apply role permissions for step 5 (relay, ECS)"
  policy      = data.aws_iam_policy_document.apply_step5.json
}

resource "aws_iam_role_policy_attachment" "apply_step5" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_step5.arn
}

data "aws_iam_policy_document" "apply_step6" {
  # ---------- Step 6: PostgreSQL on RDS ----------
  # Every RDS resource the pipeline makes is named taskapp-*. CreateDBInstance
  # is also checked against the option group it uses (the engine default).
  statement {
    sid = "Step6ProjectDatabases"
    actions = [
      "rds:CreateDBInstance",
      "rds:ModifyDBInstance",
      "rds:DeleteDBInstance",
      "rds:RebootDBInstance",
      "rds:CreateDBSubnetGroup",
      "rds:ModifyDBSubnetGroup",
      "rds:DeleteDBSubnetGroup",
      "rds:CreateDBParameterGroup",
      "rds:ModifyDBParameterGroup",
      "rds:ResetDBParameterGroup",
      "rds:DeleteDBParameterGroup",
      "rds:AddTagsToResource",
      "rds:RemoveTagsFromResource",
    ]
    resources = [
      "arn:${local.partition}:rds:${var.region}:${local.account_id}:db:${var.project}-*",
      "arn:${local.partition}:rds:${var.region}:${local.account_id}:subgrp:${var.project}-*",
      "arn:${local.partition}:rds:${var.region}:${local.account_id}:pg:${var.project}-*",
      "arn:${local.partition}:rds:${var.region}:${local.account_id}:og:default:postgres-*",
    ]
  }

  # No database reachable from the internet. ModifyDBInstance has no such
  # condition key; there the isolated subnets (no internet route) hold.
  statement {
    sid       = "Step6NoPublicDatabases"
    effect    = "Deny"
    actions   = ["rds:CreateDBInstance"]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "rds:PubliclyAccessible"
      values   = ["true"]
    }
  }

  # The master password lives only in Secrets Manager, managed and rotated
  # by RDS. Never a password in the Terraform state.
  statement {
    sid       = "Step6MasterPasswordManagedByRds"
    effect    = "Deny"
    actions   = ["rds:CreateDBInstance", "rds:ModifyDBInstance"]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "rds:ManageMasterUserPassword"
      values   = ["false"]
    }
  }

  statement {
    sid       = "Step6MasterPasswordRequiredOnCreate"
    effect    = "Deny"
    actions   = ["rds:CreateDBInstance"]
    resources = ["*"]
    condition {
      test     = "Null"
      variable = "rds:ManageMasterUserPassword"
      values   = ["true"]
    }
  }

  # What RDS needs from the caller to create that secret with the project
  # key (Amazon RDS User Guide, "Password management with Secrets Manager").
  statement {
    sid       = "Step6DbMasterSecrets"
    actions   = ["secretsmanager:CreateSecret", "secretsmanager:TagResource"]
    resources = ["arn:${local.partition}:secretsmanager:${var.region}:${local.account_id}:secret:rds!db-*"]
  }

  # RDS and Secrets Manager keep grants on the project key for the volume,
  # Performance Insights and the secret. Only for AWS resources, only
  # through those two services.
  statement {
    sid       = "Step6KeyGrantsForRds"
    actions   = ["kms:CreateGrant"]
    resources = [aws_kms_key.main.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["rds.${var.region}.amazonaws.com", "secretsmanager.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "Bool"
      variable = "kms:GrantIsForAWSResource"
      values   = ["true"]
    }
  }

  # The log group RDS exports PostgreSQL logs to, created first so it is
  # encrypted with the project key and expires.
  statement {
    sid = "Step6DatabaseLogGroup"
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
    resources = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:/aws/rds/instance/${var.project}-*"]
  }

  # Terraform runs the migration function during apply. It invokes the
  # qualified ARN (...:function:taskapp-db-migrate:$LATEST), so both forms.
  statement {
    sid     = "Step6RunMigrations"
    actions = ["lambda:InvokeFunction"]
    resources = [
      "arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:${var.project}-db-migrate",
      "arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:${var.project}-db-migrate:*",
    ]
  }
}

resource "aws_iam_policy" "apply_step6" {
  name        = "${var.project}-apply-step6"
  description = "Apply role permissions for step 6 (database)"
  policy      = data.aws_iam_policy_document.apply_step6.json
}

resource "aws_iam_role_policy_attachment" "apply_step6" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_step6.arn
}

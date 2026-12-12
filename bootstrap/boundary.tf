# Every role the pipeline creates (ECS task and execution roles, the flow log
# role, lifecycle hook functions) must carry this boundary. Whatever inline
# policy the apply role writes, these roles can never do more than this.
# Each milestone adds only what its workloads need, in its own statement.
data "aws_iam_policy_document" "workload_boundary" {
  # Step 1: VPC flow logs write to project log groups.
  statement {
    sid = "Step1WriteProjectLogs"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    # The trailing * also covers ":log-stream:<name>". The IAM console's policy
    # summary still says these grant nothing; the policy simulator shows they
    # are allowed (scripts/test-guardrails.ps1).
    resources = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:${local.log_prefix}*"]
  }

  # Describe calls have no resource-level permissions. The flow logs service
  # calls DescribeLogGroups before it writes.
  statement {
    sid       = "Step1DescribeLogGroups"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }

  # Step 5: the JWKS relay writes the key set, the API reads it. One object.
  # The bucket policy separately refuses writes from anyone but the relay.
  statement {
    sid       = "Step5JwksObject"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.jwks.arn}/jwks.json"]
  }

  # Step 5: ECS task execution role pulls the project's images (ECR is
  # encrypted with the project key) and writes container logs.
  statement {
    sid       = "Step5EcrToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid = "Step5PullProjectImages"
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchCheckLayerAvailability",
      "ecr:DescribeImageSigningStatus",
    ]
    resources = ["arn:${local.partition}:ecr:${var.region}:${local.account_id}:repository/${var.project}/*"]
  }

  statement {
    sid       = "Step5DecryptProjectKey"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.main.arn]
  }

  # Step 5: the signature check hook reads the service revision ECS is about
  # to start. IAM authorizes this call against the service ARN, not the
  # revision ARN (the first deploy's hook was denied on service/taskapp/web).
  statement {
    sid     = "Step5ReadServiceRevisions"
    actions = ["ecs:DescribeServiceRevisions"]
    resources = [
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:service/${var.project}/*",
      "arn:${local.partition}:ecs:${var.region}:${local.account_id}:service-revision/${var.project}/*",
    ]
  }

  # Before tasks launch, a service revision lists no resolved images, so the
  # hook reads the pinned digests from the task definition. Read-only, and
  # it supports no resource or condition (Service Authorization Reference).
  statement {
    sid       = "Step5ReadTaskDefinitions"
    actions   = ["ecs:DescribeTaskDefinition"]
    resources = ["*"]
  }

  # Step 5: the ECS infrastructure role. The same actions as the AWS managed
  # AmazonECSInfrastructureRolePolicyForLoadBalancers, limited to this
  # project's load balancer, plus invoking the project's hook functions.
  statement {
    sid = "Step5EcsReadLoadBalancers"
    actions = [
      "elasticloadbalancing:DescribeListeners",
      "elasticloadbalancing:DescribeRules",
      "elasticloadbalancing:DescribeTargetGroups",
      "elasticloadbalancing:DescribeTargetHealth",
    ]
    resources = ["*"]
  }

  statement {
    sid = "Step5EcsShiftTraffic"
    actions = [
      "elasticloadbalancing:RegisterTargets",
      "elasticloadbalancing:DeregisterTargets",
      "elasticloadbalancing:ModifyListener",
      "elasticloadbalancing:ModifyRule",
    ]
    resources = [
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:targetgroup/${var.project}-*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:listener/app/${var.project}-*/*/*",
      "arn:${local.partition}:elasticloadbalancing:${var.region}:${local.account_id}:listener-rule/app/${var.project}-*/*/*/*",
    ]
  }

  statement {
    sid       = "Step5InvokeProjectHooks"
    actions   = ["lambda:InvokeFunction"]
    resources = ["arn:${local.partition}:lambda:${var.region}:${local.account_id}:function:${var.project}-*"]
  }

  # Step 6: the API signs in to PostgreSQL with IAM as taskapp_app, and as no
  # other database user. The ARN holds the instance's resource ID (random),
  # so the user name is the scope here; the task role names the instance.
  statement {
    sid       = "Step6ConnectAsAppUser"
    actions   = ["rds-db:connect"]
    resources = ["arn:${local.partition}:rds-db:${var.region}:${local.account_id}:dbuser:*/taskapp_app"]
  }

  # Step 6: the migration function reads the master password RDS keeps in
  # Secrets Manager. RDS names these secrets rds!db-<id>.
  statement {
    sid       = "Step6ReadDbMasterSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["arn:${local.partition}:secretsmanager:${var.region}:${local.account_id}:secret:rds!db-*"]
  }

  # Step 6: a function attached to the VPC manages its own network
  # interfaces (the actions of AWSLambdaVPCAccessExecutionRole), in this
  # account and region. The function's role names the subnets and group.
  statement {
    sid     = "Step6LambdaCreateInterfaces"
    actions = ["ec2:CreateNetworkInterface"]
    resources = [
      "arn:${local.partition}:ec2:${var.region}:${local.account_id}:network-interface/*",
      "arn:${local.partition}:ec2:${var.region}:${local.account_id}:subnet/*",
      "arn:${local.partition}:ec2:${var.region}:${local.account_id}:security-group/*",
    ]
  }

  statement {
    sid = "Step6LambdaManageInterfaces"
    actions = [
      "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses",
      "ec2:UnassignPrivateIpAddresses",
    ]
    resources = ["arn:${local.partition}:ec2:${var.region}:${local.account_id}:network-interface/*"]
  }

  # Describe calls support no resource-level permissions.
  statement {
    sid       = "Step6LambdaDescribeNetwork"
    actions   = ["ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "workload_boundary" {
  name        = "${var.project}-workload-boundary"
  description = "Permissions boundary for every role the ${var.project} pipeline creates"
  policy      = data.aws_iam_policy_document.workload_boundary.json
}

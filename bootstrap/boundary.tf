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
}

resource "aws_iam_policy" "workload_boundary" {
  name        = "${var.project}-workload-boundary"
  description = "Permissions boundary for every role the ${var.project} pipeline creates"
  policy      = data.aws_iam_policy_document.workload_boundary.json
}

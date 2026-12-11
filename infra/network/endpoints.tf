# The S3 gateway endpoint has no hourly charge, so it is created now. ECR
# stores image layers in S3, so tasks need it to pull images.
# Interface endpoints (ECR, Logs, Secrets Manager, KMS) bill per hour per AZ
# and are added in step 3, when the first task needs them.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  policy            = data.aws_iam_policy_document.s3_endpoint.json
  tags              = { Name = "${var.project}-s3" }
}

# Traffic through the endpoint can reach only the ECR layer bucket and this
# project's own buckets, so a task cannot copy data to an arbitrary bucket.
data "aws_iam_policy_document" "s3_endpoint" {
  statement {
    sid       = "EcrImageLayers"
    actions   = ["s3:GetObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::prod-${var.region}-starport-layer-bucket/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }

  statement {
    sid = "ProjectBuckets"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:ListBucket",
    ]
    resources = [
      "arn:${data.aws_partition.current.partition}:s3:::${var.project}-*",
      "arn:${data.aws_partition.current.partition}:s3:::${var.project}-*/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

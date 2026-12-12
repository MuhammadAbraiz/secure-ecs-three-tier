# Cognito's public signing keys, copied here by the relay function in
# infra/identity so the API can read them through the VPC's S3 gateway
# endpoint. The API subnets have no internet route, and a user pool with a
# sign-in domain can't be reached through a VPC endpoint (Cognito developer
# guide, "Access Amazon Cognito using an interface endpoint").
#
# What matters here is integrity, not secrecy: the keys are public, but a
# forged key set would let someone mint tokens the API accepts. So only the
# relay role may write, and the bucket lives in bootstrap where the pipeline
# can't change its policy.

locals {
  jwks_bucket     = "${var.project}-jwks-${local.account_id}"
  jwks_relay_role = "arn:${local.partition}:iam::${local.account_id}:role/${var.project}-jwks-relay"
}

resource "aws_s3_bucket" "jwks" {
  #checkov:skip=CKV_AWS_145:The object is the user pool's public JWKS, published by Cognito to anyone. SSE-S3 covers encryption at rest; a KMS key would add grants to two roles and protect nothing secret.
  #checkov:skip=CKV_AWS_18:One small object, written hourly by one role. CloudTrail data events (step 7) record who wrote it.
  #checkov:skip=CKV_AWS_144:Single-region project. The relay rewrites the object every hour; a replica adds cost, not recovery.
  #checkov:skip=CKV2_AWS_62:Nothing consumes events from this bucket.
  bucket        = local.jwks_bucket
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "jwks" {
  bucket = aws_s3_bucket.jwks.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "jwks" {
  bucket = aws_s3_bucket.jwks.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "jwks" {
  bucket                  = aws_s3_bucket.jwks.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "jwks" {
  bucket = aws_s3_bucket.jwks.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Old versions are only kept long enough to see what changed after a key
# rotation.
resource "aws_s3_bucket_lifecycle_configuration" "jwks" {
  bucket = aws_s3_bucket.jwks.id

  rule {
    id     = "trim-old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.jwks]
}

data "aws_iam_policy_document" "jwks" {
  # Even an admin's mistake can't replace the key set: every write, delete
  # or policy change on objects is refused unless it comes from the relay.
  statement {
    sid       = "OnlyTheRelayWrites"
    effect    = "Deny"
    actions   = ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectAcl"]
    resources = ["${aws_s3_bucket.jwks.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = [local.jwks_relay_role]
    }
  }

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.jwks.arn,
      "${aws_s3_bucket.jwks.arn}/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "jwks" {
  bucket     = aws_s3_bucket.jwks.id
  policy     = data.aws_iam_policy_document.jwks.json
  depends_on = [aws_s3_bucket_public_access_block.jwks]
}

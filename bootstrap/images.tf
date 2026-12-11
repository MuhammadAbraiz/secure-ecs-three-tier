# Images are signed by ECR itself as they are pushed (ECR managed signing),
# with the identity of whoever pushes. Only the images role can push, so a
# valid signature means "pushed by the images job on main".

resource "aws_signer_signing_profile" "images" {
  # Signer profile names allow letters, digits and underscores only.
  name_prefix = "${var.project}_images_"
  platform_id = "Notation-OCI-SHA384-ECDSA"

  # Long enough to cover any image still running; short enough that a leaked
  # signature on an old image stops verifying.
  signature_validity_period {
    value = 24
    type  = "MONTHS"
  }
}

resource "awscc_ecr_signing_configuration" "this" {
  rules = [{
    signing_profile_arn = aws_signer_signing_profile.images.arn
    repository_filters = [{
      filter      = "${var.project}/*"
      filter_type = "WILDCARD_MATCH"
    }]
  }]
}

# ---------- The role the images workflow assumes ----------
data "aws_iam_policy_document" "images_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.token}:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only a job in the "images" environment, which only main can use.
    condition {
      test     = "StringEquals"
      variable = "${local.token}:sub"
      values   = ["${local.sub_prefix}:environment:images"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.token}:ref"
      values   = ["refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "images" {
  name                 = "${var.project}-images"
  description          = "Builds push images to the project's ECR repositories; ECR signs them."
  assume_role_policy   = data.aws_iam_policy_document.images_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "images" {
  # Registry login has no resource-level permission.
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  # Push, and read back what was pushed (digest, signing status, scan results).
  statement {
    sid = "PushToProjectRepos"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "ecr:BatchGetImage",
      "ecr:DescribeImages",
      "ecr:DescribeImageSigningStatus",
      "ecr:DescribeImageScanFindings",
    ]
    resources = [for r in aws_ecr_repository.app : r.arn]
  }

  # ECR signs with the pusher's identity, so the pusher needs this.
  statement {
    sid       = "SignWithProjectProfile"
    actions   = ["signer:SignPayload"]
    resources = [aws_signer_signing_profile.images.arn]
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

resource "aws_iam_role_policy" "images" {
  name   = "images"
  role   = aws_iam_role.images.id
  policy = data.aws_iam_policy_document.images.json
}

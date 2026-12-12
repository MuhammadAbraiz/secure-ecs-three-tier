# Repositories live in the bootstrap so images survive a teardown of the app
# stack and the app stack can pin them by digest.
resource "aws_ecr_repository" "app" {
  for_each = toset(["web", "api"])

  name = "${var.project}/${each.key}"

  # A tag can never be moved to a different image after it is pushed.
  image_tag_mutability = "IMMUTABLE"

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.main.arn
  }

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  for_each   = aws_ecr_repository.app
  repository = each.value.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Untagged layers left by failed pushes"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = { type = "expire" }
      },
      {
        rulePriority = 2
        description  = "Keep the 20 newest images for rollback"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 20
        }
        action = { type = "expire" }
      },
    ]
  })
}

# Only the images role may push or delete. ECR managed signing signs with the
# pusher's identity, so this is what makes a valid signature mean "pushed by
# the images job on main", and not just "pushed by someone in the account".
# AWS services and service-linked roles acting for the account (lifecycle
# expiry, signing) are not affected.
data "aws_iam_policy_document" "ecr_push_only_from_images" {
  statement {
    sid    = "OnlyTheImagesRoleWrites"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions = [
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "ecr:BatchDeleteImage",
      "ecr:PutImageTagMutability",
    ]
    # Service-linked roles too: if ECR ever writes the signature artifact
    # through one, signing must keep working.
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values = [
        aws_iam_role.images.arn,
        "arn:${local.partition}:iam::${local.account_id}:role/aws-service-role/*",
      ]
    }
    condition {
      test     = "Bool"
      variable = "aws:PrincipalIsAWSService"
      values   = ["false"]
    }
  }
}

resource "aws_ecr_repository_policy" "app" {
  for_each   = aws_ecr_repository.app
  repository = each.value.name
  policy     = data.aws_iam_policy_document.ecr_push_only_from_images.json
}

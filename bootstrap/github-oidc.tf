# The account already trusts GitHub's OIDC issuer (one provider per issuer is
# allowed per account), so this stack reads it instead of creating it.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  token = "token.actions.githubusercontent.com"

  # Repos created after 15 July 2026 get the immutable sub format with numeric
  # owner and repo IDs, so a renamed or recreated repo can't match.
  sub_prefix      = "repo:${var.github_owner}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}"
  sub_pr          = "${local.sub_prefix}:pull_request"
  sub_main        = "${local.sub_prefix}:ref:refs/heads/main"
  sub_environment = "${local.sub_prefix}:environment:production"
}

# PR plan role: pull requests only, read only.
# Access Analyzer warns SPECIFIC_GITHUB_REPO_AND_BRANCH_RECOMMENDED here because
# a pull_request token names no branch. Accepted: the role can't write
# anything, and GitHub doesn't give fork PRs an OIDC token.
data "aws_iam_policy_document" "plan_pr_trust" {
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
    condition {
      test     = "StringEquals"
      variable = "${local.token}:sub"
      values   = [local.sub_pr]
    }
  }
}

# Plan role: pushes to main only. Uploads the plan the apply job runs.
data "aws_iam_policy_document" "plan_trust" {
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
    condition {
      test     = "StringEquals"
      variable = "${local.token}:sub"
      values   = [local.sub_main]
    }
  }
}

# Apply role: only a job in the production environment, running on main.
data "aws_iam_policy_document" "apply_trust" {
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
    condition {
      test     = "StringEquals"
      variable = "${local.token}:sub"
      values   = [local.sub_environment]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.token}:ref"
      values   = ["refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "plan_pr" {
  name                 = "${var.project}-plan-pr"
  description          = "Terraform plan preview from pull requests. Read only, no writes."
  assume_role_policy   = data.aws_iam_policy_document.plan_pr_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role" "plan" {
  name                 = "${var.project}-plan"
  description          = "Terraform plan on main. Takes the lock and uploads the saved plan."
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role" "apply" {
  name                 = "${var.project}-apply"
  description          = "Terraform apply from the approved production environment."
  assume_role_policy   = data.aws_iam_policy_document.apply_trust.json
  max_session_duration = 3600
}

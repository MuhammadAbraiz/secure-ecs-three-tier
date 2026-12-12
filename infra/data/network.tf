# Who can reach the database. The API's rule (API tasks -> 5432) lives in
# infra/app, next to the API's security group. Here: the database itself,
# the migration function, and the Secrets Manager endpoint only that
# function uses. The endpoint bills per hour per AZ, so it lives in this
# stack and goes away with a teardown.

resource "aws_security_group" "db" {
  name        = "${var.project}-db"
  description = "PostgreSQL: 5432 from the API tasks and the migration function only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-db" }
}

resource "aws_security_group" "migrate" {
  name        = "${var.project}-db-migrate"
  description = "Migration function: PostgreSQL and the Secrets Manager endpoint only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-db-migrate" }

  # Lambda deletes the function's network interfaces up to 20 minutes after
  # the function, using the function's role. On destroy, this group waits for
  # that, and the role is destroyed only after the group (depends_on). The
  # first teardown deleted the role first and left the interfaces stuck
  # (evidence/step6-deploy.txt).
  timeouts {
    delete = "40m"
  }

  depends_on = [aws_iam_role_policy.migrate]
}

resource "aws_security_group" "secrets_endpoint" {
  name        = "${var.project}-secrets-endpoint"
  description = "Secrets Manager endpoint: HTTPS from the migration function only"
  vpc_id      = data.aws_vpc.main.id
  tags        = { Name = "${var.project}-secrets-endpoint" }
}

resource "aws_vpc_security_group_ingress_rule" "db_from_migrate" {
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from the migration function"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.migrate.id
}

resource "aws_vpc_security_group_egress_rule" "migrate_to_db" {
  security_group_id            = aws_security_group.migrate.id
  description                  = "PostgreSQL"
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
  referenced_security_group_id = aws_security_group.db.id
}

resource "aws_vpc_security_group_egress_rule" "migrate_to_secrets" {
  security_group_id            = aws_security_group.migrate.id
  description                  = "HTTPS to the Secrets Manager endpoint"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.secrets_endpoint.id
}

resource "aws_vpc_security_group_ingress_rule" "secrets_from_migrate" {
  security_group_id            = aws_security_group.secrets_endpoint.id
  description                  = "HTTPS from the migration function"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.migrate.id
}

# Through this endpoint: only reading the database's master secret, and
# only by this account's principals.
data "aws_iam_policy_document" "secrets_endpoint" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_db_instance.main.master_user_secret[0].secret_arn]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = data.aws_vpc.main.id
  service_name        = "com.amazonaws.${var.region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = data.aws_subnets.private.ids
  security_group_ids  = [aws_security_group.secrets_endpoint.id]
  private_dns_enabled = true
  policy              = data.aws_iam_policy_document.secrets_endpoint.json
  tags                = { Name = "${var.project}-secretsmanager", Purpose = "Database master secret, for migrations" }
}

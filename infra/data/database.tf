# PostgreSQL in the isolated subnets. Nobody signs in with a stored password:
# the API uses 15-minute IAM tokens (taskapp_app), and the master password
# exists only in Secrets Manager, created and rotated by RDS, read only by
# the migration function (migrate.tf).

locals {
  db_identifier = "${var.project}-db"
}

resource "aws_db_subnet_group" "main" {
  name        = "${var.project}-isolated"
  description = "Isolated subnets: no route to or from the internet"
  subnet_ids  = data.aws_subnets.isolated.ids
}

resource "aws_db_parameter_group" "postgres" {
  name        = "${var.project}-postgres17"
  family      = "postgres17"
  description = "TLS only; logs sign-ins, schema changes and slow queries"

  # These two already equal the RDS defaults for PostgreSQL 17; set so a
  # default change can't loosen them. RDS records a default-valued parameter
  # as pending-reboot, so that's stated here too, or every plan shows a change.
  # The value is already in force: nothing waits for a reboot.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "ssl_min_protocol_version"
    value        = "TLSv1.2"
    apply_method = "pending-reboot"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  # Schema changes only. Never "all": that would log every task title.
  parameter {
    name  = "log_statement"
    value = "ddl"
  }

  # Statements slower than a second...
  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  # ...without their bind values (task titles, user IDs).
  parameter {
    name  = "log_parameter_max_length"
    value = "0"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# Created before the instance so the exported logs are encrypted with the
# project key and expire. RDS picks these names.
resource "aws_cloudwatch_log_group" "postgresql" {
  #checkov:skip=CKV_AWS_338:30 days covers the sessions I'd look back on; longer costs more and adds no review.
  for_each          = toset(["postgresql", "upgrade"])
  name              = "/aws/rds/instance/${local.db_identifier}/${each.key}"
  retention_in_days = 30
  kms_key_id        = var.kms_key_arn
}

resource "aws_db_instance" "main" {
  #checkov:skip=CKV_AWS_157:Single-AZ keeps the bill low for a demo that is torn down between sessions. Multi-AZ is one argument (multi_az = true) and roughly doubles the cost.
  #checkov:skip=CKV_AWS_293:The database holds only test data and is rebuilt for each test session; with deletion protection the teardown would need a second apply. In production: deletion_protection = true and a final snapshot.
  #checkov:skip=CKV_AWS_118:Enhanced Monitoring needs a role for monitoring.rds.amazonaws.com with an AWS managed policy (attaching managed policies is denied to the pipeline) and writes to an account-wide log group the project key doesn't cover. Performance Insights and CloudWatch metrics cover one micro instance.
  identifier     = local.db_identifier
  engine         = "postgres"
  engine_version = "17"
  instance_class = var.instance_class
  db_name        = "taskapp"
  port           = 5432

  # RDS creates the password, stores it in Secrets Manager encrypted with
  # the project key, and rotates it every 7 days. It never enters the state.
  username                      = "taskapp_admin"
  manage_master_user_password   = true
  master_user_secret_kms_key_id = var.kms_key_arn

  # The API signs in with IAM tokens (taskapp_app has rds_iam).
  iam_database_authentication_enabled = true

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true
  kms_key_id        = var.kms_key_arn

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = false
  network_type           = "IPV4"

  parameter_group_name = aws_db_parameter_group.postgres.name
  # The ECC certificate authority. Clients verify the server with the RDS
  # bundle (verify-full), so the host name is checked too.
  ca_cert_identifier = "rds-ca-ecc384-g1"

  auto_minor_version_upgrade = true
  backup_retention_period    = 7
  copy_tags_to_snapshot      = true
  delete_automated_backups   = true
  skip_final_snapshot        = true
  deletion_protection        = false

  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]

  # 7 days of Performance Insights is free.
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = var.kms_key_arn
  performance_insights_retention_period = 7

  apply_immediately = true

  depends_on = [aws_cloudwatch_log_group.postgresql]
}

output "db_identifier" {
  value = aws_db_instance.main.identifier
}

output "db_security_group_id" {
  value = aws_security_group.db.id
}

# The report the migration function returned: files applied this run and
# the result of each check. No secrets in it.
output "migration_report" {
  value = jsondecode(aws_lambda_invocation.migrate.result)
}

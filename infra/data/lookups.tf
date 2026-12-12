# Everything this stack needs from infra/network, looked up by name or tag.

locals {
  account_id = data.aws_caller_identity.current.account_id
}

data "aws_vpc" "main" {
  tags = { Name = var.project }
}

# The database: no route to or from the internet (infra/network/vpc.tf).
data "aws_subnets" "isolated" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.main.id]
  }
  tags = { Tier = "isolated" }
}

# The migration function and the Secrets Manager endpoint.
data "aws_subnets" "private" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.main.id]
  }
  tags = { Tier = "private" }
}

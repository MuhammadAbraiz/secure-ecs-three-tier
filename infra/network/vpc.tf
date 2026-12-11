# Pinned by zone ID, not name: names like us-east-1a map to different
# physical zones in different accounts, and a new zone must not reshuffle
# the subnets.
data "aws_availability_zones" "selected" {
  state = "available"
  filter {
    name   = "zone-id"
    values = var.az_ids
  }
}

locals {
  azs = sort(data.aws_availability_zones.selected.names)

  # One /24 per subnet. Gaps between tiers leave room to add AZs later.
  subnets = {
    public   = { for i, az in local.azs : az => cidrsubnet(var.vpc_cidr, 8, i) }
    private  = { for i, az in local.azs : az => cidrsubnet(var.vpc_cidr, 8, 10 + i) }
    isolated = { for i, az in local.azs : az => cidrsubnet(var.vpc_cidr, 8, 20 + i) }
  }
}

resource "aws_vpc" "main" {
  cidr_block = var.vpc_cidr
  # Both are required for private DNS on interface VPC endpoints.
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = var.project }
}

# The default security group allows all traffic between its members. Nothing
# should use it, so it is taken over with no rules at all.
resource "aws_default_security_group" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-default-unused" }
}

# ---------- Public tier: only the load balancer lives here ----------
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = var.project }
}

resource "aws_subnet" "public" {
  for_each          = local.subnets.public
  vpc_id            = aws_vpc.main.id
  availability_zone = each.key
  cidr_block        = each.value
  # The ALB gets its own addresses; nothing else should get a public IP.
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-public-${each.key}", Tier = "public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# ---------- Private tier: ECS tasks, no route to the internet ----------
# AWS services are reached through VPC endpoints (endpoints.tf).
resource "aws_subnet" "private" {
  for_each          = local.subnets.private
  vpc_id            = aws_vpc.main.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = { Name = "${var.project}-private-${each.key}", Tier = "private" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-private" }
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

# ---------- Isolated tier: RDS only ----------
resource "aws_subnet" "isolated" {
  for_each          = local.subnets.isolated
  vpc_id            = aws_vpc.main.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = { Name = "${var.project}-isolated-${each.key}", Tier = "isolated" }
}

# A route table with only the local route: nothing in here can reach outside
# the VPC, not even AWS endpoints.
resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-isolated" }
}

resource "aws_route_table_association" "isolated" {
  for_each       = aws_subnet.isolated
  subnet_id      = each.value.id
  route_table_id = aws_route_table.isolated.id
}

# Second layer under the security groups: the isolated subnets accept
# PostgreSQL only from the private subnets and answer only to them.
resource "aws_network_acl" "isolated" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = [for s in aws_subnet.isolated : s.id]
  tags       = { Name = "${var.project}-isolated" }
}

resource "aws_network_acl_rule" "isolated_in_postgres" {
  for_each       = { for i, cidr in values(local.subnets.private) : i => cidr }
  network_acl_id = aws_network_acl.isolated.id
  rule_number    = 100 + each.key
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = each.value
  from_port      = 5432
  to_port        = 5432
}

# NACLs are stateless, so replies to the private subnets need their own rule
# on the ephemeral port range.
resource "aws_network_acl_rule" "isolated_out_replies" {
  for_each       = { for i, cidr in values(local.subnets.private) : i => cidr }
  network_acl_id = aws_network_acl.isolated.id
  rule_number    = 100 + each.key
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = each.value
  from_port      = 1024
  to_port        = 65535
}

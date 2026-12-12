# Checks the deployed network against the design. Each line prints PASS or
# FAIL with what was expected, so the output can go in the article.
param([string] $Project = 'taskapp', [string] $Region = 'us-east-1')

function Expect($name, $want, $got) {
  $r = if ("$got" -eq "$want") { 'PASS' } else { 'FAIL' }
  "{0}  {1,-58} expected {2,-16} got {3}" -f $r, $name, $want, $got
}
function Get-AwsJson { aws.exe @args --region $Region --output json | ConvertFrom-Json }

$vpc = (Get-AwsJson ec2 describe-vpcs --filters "Name=tag:Project,Values=$Project").Vpcs
Expect 'one VPC tagged for the project' 1 @($vpc).Count
$vpcId = $vpc[0].VpcId
Expect 'VPC DNS hostnames' 'True' (Get-AwsJson ec2 describe-vpc-attribute --vpc-id $vpcId --attribute enableDnsHostnames).EnableDnsHostnames.Value

$subnets = (Get-AwsJson ec2 describe-subnets --filters "Name=vpc-id,Values=$vpcId").Subnets
Expect 'six subnets' 6 @($subnets).Count
Expect 'subnets in zones use1-az1, use1-az2' 'use1-az1,use1-az2' ((@($subnets | % AvailabilityZoneId) | Sort-Object -Unique) -join ',')
Expect 'no subnet assigns public IPs on launch' 0 @($subnets | ? MapPublicIpOnLaunch).Count

# Routes by subnet tier: the tier is in the route table's Name tag.
$tables = (Get-AwsJson ec2 describe-route-tables --filters "Name=vpc-id,Values=$vpcId").RouteTables
foreach ($tier in 'private', 'isolated') {
  $rt = $tables | ? { ($_.Tags | ? Key -eq 'Name').Value -match $tier }
  $default = @($rt.Routes | ? { $_.DestinationCidrBlock -eq '0.0.0.0/0' -or $_.DestinationIpv6CidrBlock -eq '::/0' })
  Expect "$tier route table: no default route" 0 $default.Count
  Expect "$tier route table: associated subnets" 2 @($rt.Associations | ? SubnetId).Count
}
$iso = $tables | ? { ($_.Tags | ? Key -eq 'Name').Value -match 'isolated' }
Expect 'isolated route table: local route only' 'local' ((@($iso.Routes | % GatewayId) | Sort-Object -Unique) -join ',')

$sg = (Get-AwsJson ec2 describe-security-groups --filters "Name=vpc-id,Values=$vpcId" "Name=group-name,Values=default").SecurityGroups[0]
Expect 'default security group: inbound rules' 0 @($sg.IpPermissions).Count
Expect 'default security group: outbound rules' 0 @($sg.IpPermissionsEgress).Count

$fl = (Get-AwsJson ec2 describe-flow-logs --filter "Name=resource-id,Values=$vpcId").FlowLogs[0]
Expect 'flow log status' 'ACTIVE' $fl.FlowLogStatus
Expect 'flow log captures' 'ALL' $fl.TrafficType
Expect 'flow log aggregation (seconds)' 60 $fl.MaxAggregationInterval
$lg = (Get-AwsJson logs describe-log-groups --log-group-name-prefix $fl.LogGroupName).logGroups[0]
Expect 'flow log group retention (days)' 30 $lg.retentionInDays
Expect 'flow log group encrypted with KMS' 'True' ([bool]$lg.kmsKeyId)

$ep = (Get-AwsJson ec2 describe-vpc-endpoints --filters "Name=vpc-id,Values=$vpcId").VpcEndpoints
Expect 'gateway endpoints' 's3' ((@($ep | ? VpcEndpointType -eq 'Gateway' | % { $_.ServiceName.Split('.')[-1] })) -join ',')
# Interface endpoints come and go with the app and data stacks. Whatever is
# up must be one of these, with private DNS and its own (not the default
# full-access) policy.
$iface = @($ep | ? VpcEndpointType -eq 'Interface')
$allowedIface = 'ecr.api', 'ecr.dkr', 'logs', 'secretsmanager'
Expect 'interface endpoints outside ecr, logs, secretsmanager' '' ((@($iface | % { $_.ServiceName -replace '^com\.amazonaws\.[^.]+\.', '' } | ? { $_ -notin $allowedIface })) -join ',')
Expect 'interface endpoints without private DNS' 0 @($iface | ? { -not $_.PrivateDnsEnabled }).Count
Expect 'interface endpoints with the default full-access policy' 0 @($iface | ? { $_.PolicyDocument -match '"Action"\s*:\s*"\*"' }).Count
$igw = (Get-AwsJson ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpcId").InternetGateways
Expect 'internet gateways' 1 @($igw).Count
Expect 'NAT gateways' 0 @((Get-AwsJson ec2 describe-nat-gateways --filter "Name=vpc-id,Values=$vpcId" "Name=state,Values=available,pending").NatGateways).Count

$acl = (Get-AwsJson ec2 describe-network-acls --filters "Name=vpc-id,Values=$vpcId" "Name=default,Values=false").NetworkAcls[0]
$in = @($acl.Entries | ? { -not $_.Egress -and $_.RuleAction -eq 'allow' })
Expect 'isolated NACL inbound allows: port' '5432' ((@($in | % { $_.PortRange.From }) | Sort-Object -Unique) -join ',')
Expect 'isolated NACL inbound allows: sources' '10.20.10.0/24,10.20.11.0/24' ((@($in | % CidrBlock) | Sort-Object) -join ',')

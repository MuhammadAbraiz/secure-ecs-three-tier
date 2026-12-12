# Checks the step 1 guardrails against the live account. Each line prints
# PASS or FAIL with what was expected, so the output can go in the article.
param([string] $Project = 'taskapp', [string] $Region = 'us-east-1')

$account = aws sts get-caller-identity --query Account --output text
$bucket  = "$Project-tfstate-$account"
$b       = "arn:aws:s3:::$bucket"

function Expect($name, $want, $got) {
  $r = if ($got -eq $want) { 'PASS' } else { 'FAIL' }
  "{0}  {1,-60} expected {2,-13} got {3}" -f $r, $name, $want, $got
}

# 1. Bucket policy: a write asking for AES256 instead of KMS is refused.
$tmp = New-TemporaryFile
[IO.File]::WriteAllText($tmp, 'guardrail test')
aws s3api put-object --bucket $bucket --key test/aes256.txt --body $tmp --server-side-encryption AES256 2>$null | Out-Null
Expect 'put-object with SSE AES256' 'denied' ($(if ($LASTEXITCODE -ne 0) { 'denied' } else { 'allowed' }))

# 2. A write with no header gets the bucket default (KMS) and is accepted.
$enc = aws s3api put-object --bucket $bucket --key test/default.txt --body $tmp --query ServerSideEncryption --output text
Expect 'put-object with no header, encryption used' 'aws:kms' $enc
aws s3api delete-object --bucket $bucket --key test/default.txt | Out-Null
Remove-Item $tmp

# 3. Role permissions, checked with the IAM policy simulator.
function Sim($role, $action, $resource, $ctx) {
  $arn = "arn:aws:iam::${account}:role/$role"
  $cli = @('iam', 'simulate-principal-policy', '--policy-source-arn', $arn,
           '--action-names', $action, '--resource-arns', $resource,
           '--query', 'EvaluationResults[0].EvalDecision', '--output', 'text')
  # One context entry, or several as an array.
  if ($ctx) { $cli += @('--context-entries') + @($ctx) }
  aws @cli
}

$cases = @(
  @("$Project-plan-pr", 's3:PutObject', "$b/state/network.tfstate", 'explicitDeny'),
  @("$Project-plan-pr", 's3:PutObject', "$b/state/network.tfstate.tflock", 'explicitDeny'),
  @("$Project-plan-pr", 's3:PutObject', "$b/plans/main.tfplan", 'explicitDeny'),
  @("$Project-plan-pr", 's3:GetObject', "$b/state/network.tfstate", 'allowed'),
  @("$Project-plan-pr", 'secretsmanager:GetSecretValue', '*', 'explicitDeny'),
  @("$Project-plan", 's3:PutObject', "$b/state/network.tfstate", 'implicitDeny'),
  @("$Project-plan", 's3:PutObject', "$b/state/network.tfstate.tflock", 'allowed'),
  @("$Project-plan", 's3:PutObject', "$b/plans/main.tfplan", 'allowed'),
  @("$Project-plan", 's3:GetObject', "$b/plans/main.tfplan", 'explicitDeny'),
  @("$Project-apply", 's3:PutObject', "$b/state/network.tfstate", 'allowed'),
  @("$Project-apply", 's3:PutObject', "$b/plans/main.tfplan", 'implicitDeny'),
  @("$Project-apply", 'iam:CreateRole', "arn:aws:iam::${account}:role/$Project-x", 'implicitDeny'),
  @("$Project-apply", 'iam:DeleteRolePermissionsBoundary', "arn:aws:iam::${account}:role/$Project-x", 'explicitDeny'),
  @("$Project-apply", 'iam:UpdateAssumeRolePolicy', "arn:aws:iam::${account}:role/$Project-apply", 'explicitDeny'),
  @("$Project-apply", 'iam:PutRolePolicy', "arn:aws:iam::${account}:role/$Project-plan-pr", 'explicitDeny'),
  @("$Project-apply", 'ec2:CreateVpc', '*', 'allowed'),
  @("$Project-images", 'ecr:PutImage', "arn:aws:ecr:${Region}:${account}:repository/$Project/api", 'allowed'),
  @("$Project-images", 'ecr:PutImage', "arn:aws:ecr:${Region}:${account}:repository/other/app", 'implicitDeny'),
  @("$Project-images", 'ecr:BatchDeleteImage', "arn:aws:ecr:${Region}:${account}:repository/$Project/api", 'implicitDeny'),
  @("$Project-images", 'ecr:SetRepositoryPolicy', "arn:aws:ecr:${Region}:${account}:repository/$Project/api", 'implicitDeny'),
  @("$Project-images", 'signer:SignPayload', "arn:aws:signer:${Region}:${account}:/signing-profiles/someone_elses", 'implicitDeny'),
  @("$Project-images", 's3:GetObject', "$b/state/network.tfstate", 'implicitDeny')
)
foreach ($c in $cases) {
  Expect "$($c[0]) $($c[1]) $($c[2] -replace "^arn:aws:s3:::[^/]+/|^arn:aws:iam::\d+:|^arn:aws:(ecr|signer):[^:]+:\d+:/?", '')" $c[3] (Sim $c[0] $c[1] $c[2] $null)
}

# CreateRole with the boundary attached is allowed, without it is not.
$bnd = "arn:aws:iam::${account}:policy/$Project-workload-boundary"
Expect "$Project-apply iam:CreateRole with boundary" 'allowed' (Sim "$Project-apply" 'iam:CreateRole' "arn:aws:iam::${account}:role/$Project-x" "ContextKeyName=iam:PermissionsBoundary,ContextKeyValues=$bnd,ContextKeyType=string")

# Other regions are refused.
Expect "$Project-apply ec2:CreateVpc in eu-west-1" 'explicitDeny' (Sim "$Project-apply" 'ec2:CreateVpc' '*' 'ContextKeyName=aws:RequestedRegion,ContextKeyValues=eu-west-1,ContextKeyType=string')

# Another project's VPC can't be deleted.
Expect "$Project-apply ec2:DeleteVpc tagged Project=other" 'explicitDeny' (Sim "$Project-apply" 'ec2:DeleteVpc' "arn:aws:ec2:${Region}:${account}:vpc/vpc-0example" 'ContextKeyName=ec2:ResourceTag/Project,ContextKeyValues=other,ContextKeyType=string')

# 4. Step 4 guardrails on the apply role. The domain is read from the
#    git-ignored tfvars and never printed: labels say "app" and "apex".
$domain = ((Select-String -Path "$PSScriptRoot/../bootstrap/terraform.tfvars" -Pattern '^\s*domain_name').Line -split '"')[1]
$zoneId = (aws route53 list-hosted-zones-by-name --dns-name $domain --max-items 1 --query 'HostedZones[0].Id' --output text) -replace '^/hostedzone/', ''
$zone   = "arn:aws:route53:::hostedzone/$zoneId"
$alb    = "arn:aws:elasticloadbalancing:${Region}:${account}:loadbalancer/app/$Project-edge/0123456789abcdef"
$waf    = "arn:aws:wafv2:${Region}:${account}:regional/webacl/$Project-edge/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"
$wafLog = "arn:aws:logs:${Region}:${account}:log-group:aws-waf-logs-$Project"
$apply  = "$Project-apply"
function Ctx($key, $type, $value) { "ContextKeyName=$key,ContextKeyValues=$value,ContextKeyType=$type" }
function Dns($name, $type) {
  @((Ctx 'route53:ChangeResourceRecordSetsNormalizedRecordNames' 'stringList' $name),
    (Ctx 'route53:ChangeResourceRecordSetsRecordTypes' 'stringList' $type))
}

Expect "$apply HTTPS listener, old TLS policy 2016-08" 'explicitDeny' (Sim $apply 'elasticloadbalancing:CreateListener' $alb (Ctx 'elasticloadbalancing:SecurityPolicy' 'stringList' 'ELBSecurityPolicy-2016-08'))
Expect "$apply HTTPS listener, TLS 1.3/1.2 PQ policy" 'allowed' (Sim $apply 'elasticloadbalancing:CreateListener' $alb (Ctx 'elasticloadbalancing:SecurityPolicy' 'stringList' 'ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09'))
Expect "$apply HTTP listener (redirect only, no policy)" 'allowed' (Sim $apply 'elasticloadbalancing:CreateListener' $alb $null)
Expect "$apply load balancer not named $Project-*" 'implicitDeny' (Sim $apply 'elasticloadbalancing:CreateLoadBalancer' "arn:aws:elasticloadbalancing:${Region}:${account}:loadbalancer/app/other/0123456789abcdef" $null)
Expect "$apply DNS A record for app" 'allowed' (Sim $apply 'route53:ChangeResourceRecordSets' $zone (Dns "app.$domain" 'A'))
Expect "$apply DNS CNAME for app certificate validation" 'allowed' (Sim $apply 'route53:ChangeResourceRecordSets' $zone (Dns "_0a1b2c.app.$domain" 'CNAME'))
Expect "$apply DNS A record for apex" 'implicitDeny' (Sim $apply 'route53:ChangeResourceRecordSets' $zone (Dns $domain 'A'))
Expect "$apply DNS NS record for app" 'implicitDeny' (Sim $apply 'route53:ChangeResourceRecordSets' $zone (Dns "app.$domain" 'NS'))
Expect "$apply create user pool tagged Project=$Project" 'allowed' (Sim $apply 'cognito-idp:CreateUserPool' '*' (Ctx "aws:RequestTag/Project" 'string' $Project))
Expect "$apply create user pool tagged Project=other" 'implicitDeny' (Sim $apply 'cognito-idp:CreateUserPool' '*' (Ctx "aws:RequestTag/Project" 'string' 'other'))
Expect "$apply delete user pool" 'explicitDeny' (Sim $apply 'cognito-idp:DeleteUserPool' "arn:aws:cognito-idp:${Region}:${account}:userpool/${Region}_EXAMPLE" (Ctx "aws:ResourceTag/Project" 'string' $Project))
Expect "$apply WAF logs to the project log group" 'allowed' (Sim $apply 'wafv2:PutLoggingConfiguration' $waf (Ctx 'wafv2:LogDestinationResource' 'string' $wafLog))
Expect "$apply WAF logs to another log group" 'explicitDeny' (Sim $apply 'wafv2:PutLoggingConfiguration' $waf (Ctx 'wafv2:LogDestinationResource' 'string' "arn:aws:logs:${Region}:${account}:log-group:aws-waf-logs-other"))
Expect "$apply attach web ACL to another load balancer" 'implicitDeny' (Sim $apply 'wafv2:AssociateWebACL' "arn:aws:elasticloadbalancing:${Region}:${account}:loadbalancer/app/other/0123456789abcdef" $null)

# 5. Step 5: the JWKS relay. Only the relay role may write the key set, even
#    an administrator is refused (real request, not the simulator).
$jwksBucket = "$Project-jwks-$account"
$tmp = New-TemporaryFile
[IO.File]::WriteAllText($tmp, '{"keys":[]}')
aws s3api put-object --bucket $jwksBucket --key jwks.json --body $tmp 2>$null | Out-Null
Expect 'admin put-object jwks.json (forged key set)' 'denied' ($(if ($LASTEXITCODE -ne 0) { 'denied' } else { 'allowed' }))
Remove-Item $tmp
Expect "$apply pass a project role to Lambda" 'allowed' (Sim $apply 'iam:PassRole' "arn:aws:iam::${account}:role/$Project-jwks-relay" (Ctx 'iam:PassedToService' 'string' 'lambda.amazonaws.com'))
Expect "$apply pass a project role to EC2" 'implicitDeny' (Sim $apply 'iam:PassRole' "arn:aws:iam::${account}:role/$Project-jwks-relay" (Ctx 'iam:PassedToService' 'string' 'ec2.amazonaws.com'))
Expect "$apply create function not named $Project-*" 'implicitDeny' (Sim $apply 'lambda:CreateFunction' "arn:aws:lambda:${Region}:${account}:function:other" $null)
Expect "$apply create schedule not named $Project-*" 'implicitDeny' (Sim $apply 'events:PutRule' "arn:aws:events:${Region}:${account}:rule/other" $null)
Expect "$apply pass a project role to ECS tasks" 'allowed' (Sim $apply 'iam:PassRole' "arn:aws:iam::${account}:role/$Project-api-task" (Ctx 'iam:PassedToService' 'string' 'ecs-tasks.amazonaws.com'))
Expect "$apply attach a managed policy to a project role" 'explicitDeny' (Sim $apply 'iam:AttachRolePolicy' "arn:aws:iam::${account}:role/$Project-api-task" (Ctx 'iam:PermissionsBoundary' 'string' $bnd))
Expect "$apply create service in the project cluster" 'allowed' (Sim $apply 'ecs:CreateService' "arn:aws:ecs:${Region}:${account}:service/$Project/web" $null)
Expect "$apply create service in another cluster" 'implicitDeny' (Sim $apply 'ecs:CreateService' "arn:aws:ecs:${Region}:${account}:service/other/web" $null)
$taskDef = "arn:aws:ecs:${Region}:${account}:task-definition/$Project-web:1"
Expect "$apply task definition tagged Project=other" 'implicitDeny' (Sim $apply 'ecs:RegisterTaskDefinition' $taskDef (Ctx 'aws:RequestTag/Project' 'string' 'other'))
Expect "$apply task definition, not privileged" 'allowed' (Sim $apply 'ecs:RegisterTaskDefinition' $taskDef @((Ctx 'aws:RequestTag/Project' 'string' $Project), (Ctx 'ecs:privileged' 'string' 'false')))
Expect "$apply task definition with a privileged container" 'explicitDeny' (Sim $apply 'ecs:RegisterTaskDefinition' $taskDef @((Ctx 'aws:RequestTag/Project' 'string' $Project), (Ctx 'ecs:privileged' 'string' 'true')))

# 6. The workload boundary: project log streams only, nothing else.
$bndDoc = aws iam get-policy-version --policy-arn $bnd --version-id (aws iam get-policy --policy-arn $bnd --query Policy.DefaultVersionId --output text) --query PolicyVersion.Document --output json | Out-String | ConvertFrom-Json | ConvertTo-Json -Depth 10 -Compress
$bndFile = New-TemporaryFile
[IO.File]::WriteAllText($bndFile, '[' + ($bndDoc | ConvertTo-Json) + ']')  # a JSON list of policy strings
function SimBoundary($action, $resource) {
  aws iam simulate-custom-policy --policy-input-list "file://$bndFile" --action-names $action --resource-arns $resource --query 'EvaluationResults[0].EvalDecision' --output text
}
$lg = "arn:aws:logs:${Region}:${account}:log-group"
Expect 'boundary logs:PutLogEvents /taskapp/ stream' 'allowed' (SimBoundary 'logs:PutLogEvents' "${lg}:/$Project/vpc-flow-logs:log-stream:eni-1")
Expect 'boundary logs:CreateLogStream /taskapp/ stream' 'allowed' (SimBoundary 'logs:CreateLogStream' "${lg}:/$Project/vpc-flow-logs:log-stream:eni-1")
Expect 'boundary logs:PutLogEvents other log group' 'implicitDeny' (SimBoundary 'logs:PutLogEvents' "${lg}:/other/app:log-stream:s")
Expect 'boundary s3:GetObject' 'implicitDeny' (SimBoundary 's3:GetObject' 'arn:aws:s3:::any-bucket/key')
Expect 'boundary iam:CreateRole' 'implicitDeny' (SimBoundary 'iam:CreateRole' "arn:aws:iam::${account}:role/x")
Expect 'boundary s3:GetObject jwks.json' 'allowed' (SimBoundary 's3:GetObject' "arn:aws:s3:::$jwksBucket/jwks.json")
Expect 'boundary s3:PutObject other key in jwks bucket' 'implicitDeny' (SimBoundary 's3:PutObject' "arn:aws:s3:::$jwksBucket/other.json")
Expect 'boundary ecr:BatchGetImage project repo' 'allowed' (SimBoundary 'ecr:BatchGetImage' "arn:aws:ecr:${Region}:${account}:repository/$Project/api")
Expect 'boundary ecr:BatchGetImage other repo' 'implicitDeny' (SimBoundary 'ecr:BatchGetImage' "arn:aws:ecr:${Region}:${account}:repository/other/app")
Expect 'boundary elb:ModifyRule another load balancer' 'implicitDeny' (SimBoundary 'elasticloadbalancing:ModifyRule' "arn:aws:elasticloadbalancing:${Region}:${account}:listener-rule/app/other/0123/0456/0789")
Expect 'boundary lambda:InvokeFunction other function' 'implicitDeny' (SimBoundary 'lambda:InvokeFunction' "arn:aws:lambda:${Region}:${account}:function:other")
Expect 'boundary kms:Decrypt any other key' 'implicitDeny' (SimBoundary 'kms:Decrypt' "arn:aws:kms:${Region}:${account}:key/1234abcd-12ab-34cd-56ef-1234567890ab")
$dbUser = "arn:aws:rds-db:${Region}:${account}:dbuser:db-EXAMPLE"
Expect 'boundary rds-db:connect as taskapp_app' 'allowed' (SimBoundary 'rds-db:connect' "$dbUser/taskapp_app")
Expect 'boundary rds-db:connect as the master user' 'implicitDeny' (SimBoundary 'rds-db:connect' "$dbUser/taskapp_admin")
Expect 'boundary read the RDS master secret' 'allowed' (SimBoundary 'secretsmanager:GetSecretValue' "arn:aws:secretsmanager:${Region}:${account}:secret:rds!db-0123-AbCdEf")
Expect 'boundary read any other secret' 'implicitDeny' (SimBoundary 'secretsmanager:GetSecretValue' "arn:aws:secretsmanager:${Region}:${account}:secret:other-AbCdEf")
Remove-Item $bndFile

# 7. Step 6: the database. Public instances and passwords outside Secrets
#    Manager are refused whatever the Terraform code says.
$db = "arn:aws:rds:${Region}:${account}:db:$Project-db"
$mm = 'rds:ManageMasterUserPassword'
$keyArn = aws kms describe-key --key-id "alias/$Project" --region $Region --query KeyMetadata.Arn --output text
Expect "$apply create database, private, password in Secrets Manager" 'allowed' (Sim $apply 'rds:CreateDBInstance' $db @((Ctx 'rds:PubliclyAccessible' 'boolean' 'false'), (Ctx $mm 'boolean' 'true')))
Expect "$apply create database, publicly accessible" 'explicitDeny' (Sim $apply 'rds:CreateDBInstance' $db @((Ctx 'rds:PubliclyAccessible' 'boolean' 'true'), (Ctx $mm 'boolean' 'true')))
Expect "$apply create database with a password I set" 'explicitDeny' (Sim $apply 'rds:CreateDBInstance' $db @((Ctx 'rds:PubliclyAccessible' 'boolean' 'false'), (Ctx $mm 'boolean' 'false')))
Expect "$apply create database, password not managed (key absent)" 'explicitDeny' (Sim $apply 'rds:CreateDBInstance' $db (Ctx 'rds:PubliclyAccessible' 'boolean' 'false'))
Expect "$apply switch the database to a password I set" 'explicitDeny' (Sim $apply 'rds:ModifyDBInstance' $db (Ctx $mm 'boolean' 'false'))
Expect "$apply delete a database not named $Project-*" 'implicitDeny' (Sim $apply 'rds:DeleteDBInstance' "arn:aws:rds:${Region}:${account}:db:other" $null)
Expect "$apply key grant for RDS" 'allowed' (Sim $apply 'kms:CreateGrant' $keyArn @((Ctx 'kms:ViaService' 'string' "rds.$Region.amazonaws.com"), (Ctx 'kms:GrantIsForAWSResource' 'boolean' 'true')))
Expect "$apply key grant called directly" 'implicitDeny' (Sim $apply 'kms:CreateGrant' $keyArn (Ctx 'kms:GrantIsForAWSResource' 'boolean' 'false'))

# 8. Hardening after the security review. The signature check is out of the
#    pipeline's reach, the closed route tables stay closed, function code
#    can't use Lambda's network permissions, and only the images role pushes.
$hookFn  = "arn:aws:lambda:${Region}:${account}:function:$Project-signature-check"
$relayFn = "arn:aws:lambda:${Region}:${account}:function:$Project-jwks-relay"
Expect "$apply update the signature check's code" 'explicitDeny' (Sim $apply 'lambda:UpdateFunctionCode' $hookFn $null)
Expect "$apply change the signature check's configuration" 'explicitDeny' (Sim $apply 'lambda:UpdateFunctionConfiguration' $hookFn $null)
Expect "$apply update another project function (control)" 'allowed' (Sim $apply 'lambda:UpdateFunctionCode' $relayFn $null)
Expect "$apply edit the signature check's role policy" 'explicitDeny' (Sim $apply 'iam:PutRolePolicy' "arn:aws:iam::${account}:role/$Project-signature-check" (Ctx 'iam:PermissionsBoundary' 'string' $bnd))
Expect "$apply delete the signature check's log group" 'explicitDeny' (Sim $apply 'logs:DeleteLogGroup' "arn:aws:logs:${Region}:${account}:log-group:/$Project/signature-check" $null)
function RouteTable($name) {
  $id = aws ec2 describe-route-tables --region $Region --filters "Name=tag:Name,Values=$name" --query 'RouteTables[0].RouteTableId' --output text
  "arn:aws:ec2:${Region}:${account}:route-table/$id"
}
$rtPrivate, $rtIsolated, $rtPublic = (RouteTable "$Project-private"), (RouteTable "$Project-isolated"), (RouteTable "$Project-public")
Expect "$apply add a route to the isolated route table" 'explicitDeny' (Sim $apply 'ec2:CreateRoute' $rtIsolated $null)
Expect "$apply add a route to the private route table" 'explicitDeny' (Sim $apply 'ec2:CreateRoute' $rtPrivate $null)
Expect "$apply replace a route in the isolated route table" 'explicitDeny' (Sim $apply 'ec2:ReplaceRoute' $rtIsolated $null)
Expect "$apply move a subnet off the isolated route table" 'explicitDeny' (Sim $apply 'ec2:DisassociateRouteTable' $rtIsolated $null)
Expect "$apply add a route to the public route table (control)" 'allowed' (Sim $apply 'ec2:CreateRoute' $rtPublic $null)

$bndDoc = aws iam get-policy-version --policy-arn $bnd --version-id (aws iam get-policy --policy-arn $bnd --query Policy.DefaultVersionId --output text) --query PolicyVersion.Document --output json | Out-String | ConvertFrom-Json | ConvertTo-Json -Depth 10 -Compress
$bndFile = New-TemporaryFile
[IO.File]::WriteAllText($bndFile, '[' + ($bndDoc | ConvertTo-Json) + ']')
function SimBoundaryCtx($action, $resource, $ctx) {
  $cli = @('iam', 'simulate-custom-policy', '--policy-input-list', "file://$bndFile", '--action-names', $action,
           '--resource-arns', $resource, '--query', 'EvaluationResults[0].EvalDecision', '--output', 'text')
  if ($ctx) { $cli += @('--context-entries') + @($ctx) }
  aws @cli
}
Expect 'boundary invoke the signature check' 'allowed' (SimBoundaryCtx 'lambda:InvokeFunction' $hookFn $null)
Expect 'boundary invoke any other project function as a hook' 'implicitDeny' (SimBoundaryCtx 'lambda:InvokeFunction' $relayFn $null)
Expect 'boundary create a network interface (Lambda itself)' 'allowed' (SimBoundaryCtx 'ec2:CreateNetworkInterface' '*' $null)
Expect 'boundary create a network interface from function code' 'explicitDeny' (SimBoundaryCtx 'ec2:CreateNetworkInterface' '*' (Ctx 'lambda:SourceFunctionArn' 'string' "arn:aws:lambda:${Region}:${account}:function:$Project-db-migrate"))
Expect 'boundary describe subnets from function code' 'explicitDeny' (SimBoundaryCtx 'ec2:DescribeSubnets' '*' (Ctx 'lambda:SourceFunctionArn' 'string' "arn:aws:lambda:${Region}:${account}:function:$Project-db-migrate"))
Remove-Item $bndFile

# Real requests, as an administrator: the repository policy refuses anyone
# but the images role, before ECR even looks at the manifest.
function Denied($cmd) {
  $err = (& $cmd 2>&1 | Out-String)
  if ($err -match 'explicit deny in a resource-based policy') { 'denied' } elseif ($LASTEXITCODE -eq 0) { 'allowed' } else { 'other error' }
}
Expect 'admin push an image to taskapp/api' 'denied' (Denied { aws ecr put-image --region $Region --repository-name "$Project/api" --image-tag guardrail-test --image-manifest '{"schemaVersion":2}' })
Expect 'admin delete an image from taskapp/api' 'denied' (Denied { aws ecr batch-delete-image --region $Region --repository-name "$Project/api" --image-ids "imageDigest=sha256:$('0' * 64)" })

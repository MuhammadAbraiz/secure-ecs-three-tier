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
  if ($ctx) { $cli += @('--context-entries', $ctx) }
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

# 4. The workload boundary: project log streams only, nothing else.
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
Remove-Item $bndFile

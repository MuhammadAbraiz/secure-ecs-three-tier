# Runs IAM Access Analyzer policy validation on the live bootstrap policies.
# Prints one line per policy: "no findings", or each finding.
param(
  [string] $Project = 'taskapp',
  [string] $Region = 'us-east-1'
)

function Test-Policy($name, $doc, $type, $resourceType) {
  $tmp = New-TemporaryFile
  [IO.File]::WriteAllText($tmp, $doc)
  $cli = @('accessanalyzer', 'validate-policy', '--region', $Region, '--policy-type', $type,
           '--policy-document', "file://$tmp", '--output', 'json')
  if ($resourceType) { $cli += @('--validate-policy-resource-type', $resourceType) }
  $out = aws @cli | ConvertFrom-Json
  Remove-Item $tmp
  if ($out.findings.Count -eq 0) { "{0,-28} no findings" -f $name; return }
  foreach ($f in $out.findings) { "{0,-28} {1} {2}: {3}" -f $name, $f.findingType, $f.issueCode, $f.findingDetails }
}

$account = aws sts get-caller-identity --query Account --output text

foreach ($role in "$Project-plan-pr", "$Project-plan", "$Project-apply", "$Project-images") {
  $trust = aws iam get-role --role-name $role --query Role.AssumeRolePolicyDocument --output json
  Test-Policy "$role trust" $trust 'RESOURCE_POLICY' 'AWS::IAM::AssumeRolePolicyDocument'
  foreach ($p in (aws iam list-role-policies --role-name $role --query PolicyNames --output json | ConvertFrom-Json)) {
    $doc = aws iam get-role-policy --role-name $role --policy-name $p --query PolicyDocument --output json
    Test-Policy "$role/$p" $doc 'IDENTITY_POLICY' $null
  }
  # Customer managed policies attached from bootstrap (AWS managed ones such
  # as ReadOnlyAccess are skipped: AWS maintains them).
  $attached = aws iam list-attached-role-policies --role-name $role --query "AttachedPolicies[?starts_with(PolicyArn, 'arn:aws:iam::$account')].PolicyArn" --output json | ConvertFrom-Json
  foreach ($pa in $attached) {
    $pv = aws iam get-policy --policy-arn $pa --query Policy.DefaultVersionId --output text
    $doc = aws iam get-policy-version --policy-arn $pa --version-id $pv --query PolicyVersion.Document --output json
    Test-Policy "$role/$($pa.Split('/')[-1])" $doc 'IDENTITY_POLICY' $null
  }
}

$arn = "arn:aws:iam::${account}:policy/$Project-workload-boundary"
$ver = aws iam get-policy --policy-arn $arn --query Policy.DefaultVersionId --output text
$doc = aws iam get-policy-version --policy-arn $arn --version-id $ver --query PolicyVersion.Document --output json
Test-Policy "$Project-workload-boundary" $doc 'IDENTITY_POLICY' $null

# GetKeyPolicy takes a key ID, not an alias; Access Analyzer has no KMS
# resource type, so the key policy is validated as a generic resource policy.
$keyId = aws kms describe-key --key-id "alias/$Project" --region $Region --query KeyMetadata.KeyId --output text
$doc = aws kms get-key-policy --key-id $keyId --region $Region --query Policy --output text
Test-Policy "kms key policy" $doc 'RESOURCE_POLICY' $null

$doc = aws s3api get-bucket-policy --bucket "$Project-tfstate-$account" --query Policy --output text
Test-Policy "state bucket" $doc 'RESOURCE_POLICY' 'AWS::S3::Bucket'

$doc = aws s3api get-bucket-policy --bucket "$Project-alb-logs-$account" --query Policy --output text
Test-Policy "alb logs bucket" $doc 'RESOURCE_POLICY' 'AWS::S3::Bucket'

$doc = aws s3api get-bucket-policy --bucket "$Project-jwks-$account" --query Policy --output text
Test-Policy "jwks bucket" $doc 'RESOURCE_POLICY' 'AWS::S3::Bucket'

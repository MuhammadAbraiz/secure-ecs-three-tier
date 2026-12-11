# Engineering rules

Every change to this repo follows these rules. A pull request that breaks one is not merged.

## Sources

1. Design decisions cite official AWS documentation, AWS blogs or the Terraform provider docs. Posts by others can inspire a test, never justify a setting.
2. Architecture diagrams use the official AWS Architecture Icons only.

## Code

1. Every line has a reason. A setting that is not needed is removed, not left "just in case".
2. Comments explain why, not what.
3. Versions are pinned: Terraform, providers (lock file committed for linux_amd64, windows_amd64 and darwin_arm64), container base images by digest, GitHub Actions by full commit SHA, Python and npm dependencies by lock file with hashes.
4. No secrets in code, variable files, state outputs, logs or images. Values that identify a person, such as an email address, live in an untracked `*.tfvars` file.

## AWS

1. One region, us-east-1. Pipeline IAM policies restrict `aws:RequestedRegion`.
2. Least privilege: no `*` actions, and no `*` resources unless the action has no resource-level permissions.
3. Every role the pipeline creates carries the permissions boundary from `bootstrap/`. The pipeline can never remove or replace it.
4. Encryption at rest with the project KMS key (rotation on) wherever the service supports a customer managed key. TLS in transit, enforced by policy.
5. Nothing public except the load balancer.
6. Every resource is tagged `Project`, `ManagedBy` and `Repo` through provider default tags.
7. Every layer logs (VPC flow logs, ALB, WAF, containers, CloudTrail) with a stated retention.

## Pipeline

1. Pull requests plan with a read-only role. Only an approved job on `main` applies, and it applies the saved plan that was reviewed.
2. Checkov scans the Terraform code and workflows on every pull request, and every plan that will be applied. Trivy scans every container image before it is pushed. Findings block. A skip needs a comment that says why.
3. Scanners are installed as pinned releases with verified checksums, not as third-party actions. In March 2026 attackers force-pushed 76 of 77 `trivy-action` tags to a credential stealer (GHSA-69fq-xp46-6x23); a tag is not a version.
4. Images are built once, pushed by digest, signed, and verified before ECS starts a task.

## Evidence

1. Every security control has a test that shows it working and, where possible, a negative test that shows what happens when it is bypassed.
2. Every step is captured with terminal output and console screenshots. Account IDs and other identifiers are hidden.

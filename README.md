# Secure three-tier app on ECS

A task tracker built the way I'd want a production system built: React on nginx,
a FastAPI API, and PostgreSQL on RDS, running on ECS Fargate in private subnets,
deployed only through an approval-gated Terraform pipeline. Every security
control has a test that shows it working.

![Target architecture](docs/architecture.png)

*Target architecture, drawn with the official AWS Architecture Icons.*

This repo is built in steps, and I write up each step as an article with every
command and screenshot, so you can follow along in your own AWS account.

## Status

| Step | What | State |
| --- | --- | --- |
| 1 | Bootstrap (state, KMS, OIDC roles, boundary, ECR, budget) and the VPC | Done |
| 2 | Pipeline: PR plans, approved apply of the reviewed plan | Done |
| 3 | Container images: build, scan, sign, push by digest | Next |
| 4 | ALB with HTTPS, WAF, Cognito sign-in | |
| 5 | ECS services, blue/green deploys, signature check before start | |
| 6 | RDS PostgreSQL with IAM auth and row-level security, private S3 | |
| 7 | Logs, alarms, CloudTrail, GuardDuty, and the attack articles | |

## Layout

```
bootstrap/        Applied once from a laptop: state bucket, KMS key, GitHub OIDC
                  roles, permissions boundary, ECR repositories, budget
infra/network/    VPC, subnets, routes, NACLs, S3 gateway endpoint, flow logs
.github/          PR and deploy workflows, Dependabot
scripts/          Policy validation, guardrail tests, plan summary
tools/checkov/    Checkov pinned with a SHA-256 for every package
evidence/         Redacted output of the checks for each step
docs/             Engineering rules every change follows
```

## Security decisions in steps 1 and 2

- **Three pipeline roles, not one.** Pull requests get a read-only role that
  can't take the state lock or upload a plan. Only `main` can store a plan,
  and only the `production` environment, after a human approves, can apply it.
  The apply job checks the plan's SHA-256 and age first.
- **Trust is pinned to the repo by ID.** The OIDC subject uses GitHub's
  immutable `owner@id/repo@id` format, so a renamed or recreated repo can't
  assume the roles.
- **Every role the pipeline creates carries a permissions boundary** the
  pipeline can't remove or edit.
- **State is encrypted with the project KMS key.** The bucket refuses plain
  HTTP and any write that asks for a weaker encryption. Saved plans expire
  after a day because they can hold secrets in plain text.
- **No route to the internet from private or isolated subnets.** The database
  subnets only accept PostgreSQL from the app subnets. The default security
  group has no rules.
- **Actions are pinned by commit SHA**, enforced in the repo settings. Only
  GitHub's own actions plus `hashicorp/setup-terraform` and
  `aws-actions/configure-aws-credentials` are allowed. Scanners are installed
  from hash-locked files, not third-party actions.

## Checks

```powershell
./scripts/validate-policies.ps1   # IAM Access Analyzer on every live policy
./scripts/test-guardrails.ps1     # 26 allow/deny tests against the live account
```

Latest results are in [`evidence/`](evidence/).

## Reproduce

You need an AWS account, Terraform 1.17, the AWS CLI, and the GitHub OIDC
provider already in the account.

1. Copy `bootstrap/terraform.tfvars.example` to `terraform.tfvars` and fill it in.
2. `terraform -chdir=bootstrap init && terraform -chdir=bootstrap apply`
3. Move the state into the bucket: copy `bootstrap/bootstrap.hcl.example` to
   `bootstrap.hcl`, fill it from `terraform output`, then
   `terraform -chdir=bootstrap init -backend-config=bootstrap.hcl -migrate-state`.
4. Add the repo secrets (`AWS_ACCOUNT_ID`, `PLAN_PR_ROLE_ARN`, `PLAN_ROLE_ARN`,
   `TF_STATE_BUCKET`, `KMS_KEY_ARN`, `WORKLOAD_BOUNDARY_ARN`) and a `production`
   environment with a required reviewer, limited to `main`, holding `APPLY_ROLE_ARN`.
5. Confirm the email AWS Budgets sends, or the alerts won't arrive.

## Cost

About USD 1.50 a month for the bootstrap (mostly the KMS key) and a few cents
a day for VPC flow logs. Later steps add the load balancer, Fargate tasks and
RDS; I tear those down when I'm not working on them.

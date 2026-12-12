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
| 3 | App and container images: test, build, scan, sign, push | Done |
| 4 | ALB with HTTPS, WAF, Cognito sign-in | Next |
| 5 | ECS services, blue/green deploys, signature check before start | |
| 6 | RDS PostgreSQL with IAM auth and row-level security, private S3 | |
| 7 | Logs, alarms, CloudTrail, GuardDuty, and the attack articles | |

## Layout

```
bootstrap/        Applied once from a laptop: state bucket, KMS key, GitHub OIDC
                  roles, permissions boundary, ECR repositories, image signing,
                  Route 53 hosted zone, budget
infra/network/    VPC, subnets, routes, NACLs, S3 gateway endpoint, flow logs
app/api/          FastAPI service: Cognito token checks, row-level security
app/web/          React app on unprivileged nginx, sign-in with PKCE
.github/          PR, deploy and image workflows, Dependabot
scripts/          Policy validation, guardrail and network tests, scanner
                  installers, image smoke test, plan summary
tools/checkov/    Checkov pinned with a SHA-256 for every package
evidence/         Redacted output of the checks for each step
docs/             Engineering rules every change follows
```

## Security decisions in steps 1 and 2

- **Four pipeline roles, not one.** Pull requests get a read-only role that
  can't take the state lock or upload a plan. Only `main` can store a plan,
  and only the `production` environment, after a human approves, can apply it.
  The apply job checks the plan's SHA-256 and age first. A fourth role, used
  only from the `images` environment on `main`, can push to the two
  repositories and sign with the project's signing profile, nothing else.
  Dependabot PRs get no AWS role at all.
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

## Security decisions in step 3

- **The API trusts only Cognito access tokens.** It accepts RS256 only and
  checks the issuer, `token_use`, `client_id` and expiry. Every failure gets
  the same 401, and the API docs endpoints are switched off.
- **The database enforces ownership too.** Row-level security is forced on the
  tasks table, so a query that forgets its `owner_sub` filter still sees only
  the caller's rows. The API signs in to RDS with short-lived IAM tokens over
  TLS with full certificate checks, so there is no database password.
- **The browser never stores a token.** Sign-in uses the authorization code
  flow with PKCE, and the access token lives in memory only. nginx sends a
  strict CSP, HSTS and the other security headers on every response.
- **Images run as non-root with a read-only filesystem.** The API image has no
  `pip` at run time. nginx runs unprivileged on port 8080 and hides its version.
- **Every image is scanned, tested and signed before it's used.** CI builds on
  Graviton, fails on any fixable HIGH or CRITICAL finding from Trivy, starts the
  container read-only with no Linux capabilities, then pushes it with an
  immutable tag. ECR signs it with AWS Signer on push, and the workflow waits
  until the signature is complete.
- **Dependencies are hash-locked and wait a week.** Python and npm installs are
  pinned with hashes, base images are pinned by digest, and Dependabot waits 7
  days before proposing a new release. Security fixes can skip the wait, with
  the reason written down.

## Checks

```powershell
./scripts/validate-policies.ps1   # IAM Access Analyzer on every live policy
./scripts/test-guardrails.ps1     # 32 allow/deny tests against the live account
./scripts/test-network.ps1        # 22 checks on the deployed VPC
```

Every pull request also runs `terraform fmt` and `validate`, Checkov on the
code and on the plan, the API tests against PostgreSQL 17, and the image
build, scan and smoke test. All of them must pass before `main` accepts it.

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
   Add an `images` environment limited to `main`, holding `IMAGES_ROLE_ARN`.
5. Point your domain's nameservers at the four in `terraform output name_servers`.
6. Confirm the email AWS Budgets sends, or the alerts won't arrive.

## Cost

About USD 2 a month for the bootstrap (mostly the KMS key and the hosted zone),
a few cents a day for VPC flow logs, and USD 0.02 for each image ECR signs.
Later steps add the load balancer, Fargate tasks and RDS; I tear those down
when I'm not working on them.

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
| 4 | ALB with HTTPS, WAF, Cognito sign-in | Done |
| 5 | ECS services, blue/green deploys, signature check before start | Done |
| 6 | RDS PostgreSQL with IAM auth and row-level security | Done |
|   | Hardening after a review: real signature verification, hook out of the pipeline's reach, more guard rails | Done |
| 7 | Logs, alarms, CloudTrail, GuardDuty, DNSSEC, and the attack articles | Next |

## Layout

```
bootstrap/        Applied from a laptop, never by the pipeline: state bucket, KMS
                  key, GitHub OIDC roles, permissions boundary, guard policy, ECR
                  repositories and their policy, image signing, the signature
                  check hook, Route 53 hosted zone, budget
infra/network/    VPC, subnets, routes, NACLs, S3 gateway endpoint, flow logs
infra/identity/   App certificate and Cognito user pool (stays up, free)
infra/data/       PostgreSQL on RDS, the migration function (torn down when idle)
infra/edge/       Load balancer, WAF, app DNS record (torn down when idle)
infra/app/        ECS cluster, services, endpoints (torn down when idle)
app/api/          FastAPI service: Cognito token checks, row-level security
app/web/          React app on unprivileged nginx, sign-in with PKCE
.github/          PR, deploy, teardown and image workflows, Dependabot
scripts/          Policy validation, guardrail and network tests, scanner
                  installers, image smoke test, edge test, plan and apply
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

## Security decisions in step 4

- **The deploy role enforces the TLS policy itself.** Any HTTPS listener must
  use `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (TLS 1.3 and 1.2, forward
  secrecy, post-quantum key exchange). A Terraform change can't weaken it.
- **The load balancer only talks to the app's name.** Any other Host header
  gets a 404. It drops invalid headers, uses the strictest desync protection,
  fails closed if WAF can't inspect a request, and hides its Server header.
  HSTS, nosniff and X-Frame-Options are set on every response.
- **WAF runs four AWS managed rule groups and a per-IP rate limit.** It logs
  only blocked and counted requests, with the Authorization and Cookie headers
  redacted, so the logs never hold a credential.
- **Logs live where the pipeline can't delete them.** The WAF log group and
  the access-log bucket are in bootstrap, so a teardown keeps them.
- **Sign-in is MFA-only and invite-only.** Cognito Essentials, TOTP required,
  no self sign-up, 14+ character passwords, a public client with the code flow
  and PKCE only, and 60-minute tokens.
- **The domain never appears in the repo or the public PR comments.** The
  pipeline reads it from the hosted zone, masks it in the logs and strips it
  from the plan summary.
## Security decisions in step 5

- **Nothing unsigned deploys.** Before ECS scales up a new revision, a Lambda
  hook checks every image: from this account's `taskapp/` repositories, pinned
  by digest, and with a Notation signature that verifies there and then. It
  checks the ES384 signature, the chain to the AWS Signer root pinned in the
  package, validity at signing time, expiry, the digest, the project's
  profile, and Signer's revocation status. Any other answer, or any error in
  the check, stops the deployment and ECS rolls back.
- **The deployer can't change that check.** The hook lives in the bootstrap;
  the apply role is denied every write to its function, role and log group,
  and the boundary lets ECS invoke no other function as a hook. Only the
  images role can push to ECR (repository policy), so a signature means
  "pushed by the images job on main".
- **What runs is chosen in a reviewed file.** `infra/app/release.auto.tfvars`
  pins both images by digest; changing it is a PR.
- **No internet from the app subnets.** Tasks reach ECR and CloudWatch Logs
  through interface endpoints whose policies allow only the calls the tasks
  make, by this account, on this account's resources. Cognito's signing keys
  come through a relay: a Lambda outside the VPC copies them to a bucket only
  it can write, and the API reads them through the S3 gateway endpoint.
- **Containers are boxed in.** Read-only root filesystem, numeric non-root
  users, every capability dropped, no privileged mode (the deploy role is
  denied registering one), ARM64 on Fargate Spot, no public IP.
- **Roles get only inline policies written here.** Each carries the
  boundary; the deploy role is denied attaching managed policies.

## Security decisions in step 6

- **No stored database password anywhere.** RDS creates the master password,
  keeps it in Secrets Manager under the project key and rotates it every 7
  days. The API signs in as `taskapp_app` with 15-minute IAM tokens only
  (`rds_iam`), and its role may do that on this instance, as that user,
  nothing else. The deploy role is denied creating a database whose master
  password isn't managed this way, or one that is publicly accessible.
- **The database has no route to anything.** It sits in the isolated subnets
  (a local route only), and port 5432 is open to two security groups: the
  API's and the migration function's.
- **TLS is checked from both ends.** Clients verify the server's certificate
  and host name against the RDS bundle (`verify-full`), and the server
  refuses plain connections. The migration function proves the second by
  trying one, as a user that doesn't exist, so no password is ever sent.
- **Migrations are reviewed code, applied by the pipeline.** A function in
  the private subnets runs `app/api/sql` during the apply: roles first, then
  each new file once as `taskapp_owner`. An applied file that changes or
  disappears stops the deploy. Then it checks 17 things, among them: RLS is
  enabled and forced, the API role owns nothing, can't bypass RLS, can't
  truncate, and `PUBLIC` can't connect. Any failure fails the apply.
- **Logs show who signed in and what changed, never the data.** Sign-ins,
  sign-outs, schema changes and slow queries are logged, without bind values,
  to log groups encrypted with the project key.
- **Torn-down stacks stay down.** The `PAUSED_STACKS` repo variable keeps a
  merge from rebuilding them. To bring them back, run `deploy` with only
  `infra/app` paused (the edge comes up), then with nothing paused.

## Hardening after a review

A strict review of the write-ups found six real gaps; each is fixed and
tested (`evidence/hardening.txt`):

- The signature check verifies the signature itself instead of trusting
  ECR's `COMPLETE` status, and it moved out of the pipeline's reach (step 5).
- An ECR repository policy lets only the images role push or delete,
  administrators included.
- The boundary denies the Lambda VPC network interface actions to function
  code (`lambda:SourceFunctionArn` present); Lambda itself can still attach.
- The apply role can't add or replace routes on, or move subnets off, the
  private and isolated route tables.
- The API drops its cached Cognito signing keys two hours after the last
  successful load.

## Checks

```powershell
./scripts/validate-policies.ps1   # IAM Access Analyzer on every live policy
./scripts/test-guardrails.ps1     # 94 allow/deny tests against the live account
./scripts/test-network.ps1        # 25 checks on the deployed VPC
python scripts/test-edge.py <app-host> <cognito-domain> <client-id>
                                  # 28 checks on the live edge and app from outside
```

Every pull request also runs `terraform fmt` and `validate`, Checkov on the
code and on the plan, the API and migration tests against PostgreSQL 17, and
the image build, scan and smoke test, and the signature check's 45 tests.
All of them must pass before `main` accepts it.

Latest results are in [`evidence/`](evidence/).

## Reproduce

You need an AWS account, Terraform 1.17, the AWS CLI, and the GitHub OIDC
provider already in the account.

1. Copy `bootstrap/terraform.tfvars.example` to `terraform.tfvars` and fill it in.
2. `python scripts/build-signature-check.py`, then
   `terraform -chdir=bootstrap init && terraform -chdir=bootstrap apply`.
   Apply the bootstrap once more after `infra/network` exists, so the guard
   policy picks up its route tables.
3. Move the state into the bucket: copy `bootstrap/bootstrap.hcl.example` to
   `bootstrap.hcl`, fill it from `terraform output`, then
   `terraform -chdir=bootstrap init -backend-config=bootstrap.hcl -migrate-state`.
4. Add the repo secrets (`AWS_ACCOUNT_ID`, `PLAN_PR_ROLE_ARN`, `PLAN_ROLE_ARN`,
   `TF_STATE_BUCKET`, `KMS_KEY_ARN`, `WORKLOAD_BOUNDARY_ARN`) and a `production`
   environment with a required reviewer, limited to `main`, holding `APPLY_ROLE_ARN`.
   Add an `images` environment limited to `main`, holding `IMAGES_ROLE_ARN`,
   and the `HOSTED_ZONE_ID` repo secret from `terraform output hosted_zone_id`.
5. Point your domain's nameservers at the four in `terraform output name_servers`.
6. Confirm the email AWS Budgets sends, or the alerts won't arrive.

## Cost

About USD 2 a month for the bootstrap (mostly the KMS key and the hosted zone),
a few cents a day for VPC flow logs, and USD 0.02 for each image ECR signs.
The edge (load balancer, its public IPs and WAF) costs about USD 1 a day while
it's up, so I run the `teardown` workflow when I stop and `deploy` to bring it
back. With the app up too (two Spot tasks and three interface endpoints) the
total is about USD 2.50 a day. The database adds about USD 1 a day (a
db.t4g.micro, 20 GB of gp3, and the Secrets Manager endpoint the migration
function uses), so `teardown` removes the app, the edge and the database
together. Cognito is free up to 10,000 monthly users.

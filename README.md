<div align="center">

# 🛡️ CloudGuard

### Serverless AWS Security Posture Scanner

Finds security misconfigurations in an AWS account, streams them to a live dashboard,
and emails you only when something **new and serious** appears.

[![CI](https://github.com/subhajitajodhya-dotcom/cloudguard-aws/actions/workflows/ci.yml/badge.svg)](https://github.com/subhajitajodhya-dotcom/cloudguard-aws/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-47%20passing-brightgreen)
![Coverage](https://img.shields.io/badge/coverage-89%25-brightgreen)
![Python](https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white)
![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-serverless-232F3E?logo=amazonaws&logoColor=white)
![OIDC](https://img.shields.io/badge/CI%20to%20AWS-OIDC%2C%20no%20stored%20keys-success)

[Screenshots](#-screenshots) · [Architecture](#-architecture) · [Quick start](#-quick-start) · [Design decisions](#-engineering-highlights) · [Docs](#-documentation)

<br>

<img src="screenshots/dashboard.png" alt="CloudGuard admin dashboard" width="900">

</div>

---

## At a glance

| | |
|---|---|
| **What it is** | A deployed, serverless security scanner for AWS with a real-time dashboard |
| **First real scan** | 15 findings in a sandbox account: 1 critical, 7 high, 4 medium, 3 low (score 26/100) |
| **Rules** | 11 checks across S3, network, IAM and account settings, each with a fix suggestion |
| **Infrastructure** | 89 AWS resources created by Terraform, with remote state and locking |
| **Quality** | 47 automated tests, about 89% coverage, enforced in CI (build fails under 85%) |
| **Delivery** | GitHub Actions deploys to AWS through OIDC. No AWS keys are stored in GitHub |
| **Cost** | Pay-per-use. A demo costs cents, and `terraform destroy` removes everything |

---

## Why CloudGuard

Most cloud breaches are not clever attacks. They are simple misconfigurations: a public bucket, a firewall open to the world, a root account with access keys, an access key nobody rotated.

CloudGuard checks for these problems automatically, shows them live, and keeps a history so you can see whether your security is improving.

---

## Features

- **11 security rules** with severity, explanation and remediation for every finding
- **Security score** from 0 to 100 (each open finding subtracts LOW 1, MEDIUM 3, HIGH 7, CRITICAL 10)
- **Finding lifecycle**: `open` → `resolved` (an admin accepts it) or `fixed` (a later scan no longer sees it)
- **Live dashboard**: scan progress and new findings arrive over a WebSocket, with no refresh
- **Role-based access**: `admin` can scan and resolve, `viewer` is read-only
- **Smart alerts**: Step Functions and SNS email you only when a scan finds *new* HIGH or CRITICAL problems
- **Multi-account**: a scan can assume a read-only role in another account (allow-listed)
- **Scheduled and on-demand scans** through EventBridge and SQS
- **Plug-in rules**: a new check is one small function

---

## 📸 Screenshots

<table>
  <tr>
    <td width="50%"><b>Live scan updates</b><br><img src="screenshots/live-feed.png" alt="Live feed"></td>
    <td width="50%"><b>Viewer role (read-only)</b><br><img src="screenshots/viewer.png" alt="Viewer role"></td>
  </tr>
  <tr>
    <td colspan="2"><b>CI on every push</b><br><img src="screenshots/ci-green.png" alt="CI runs"></td>
  </tr>
</table>

---

## 🏛️ Architecture

```mermaid
flowchart LR
  U[Browser] -->|HTTPS| CF[CloudFront + private S3]
  U -->|REST + JWT| HA[API Gateway HTTP API]
  U <-->|WebSocket + JWT| WA[API Gateway WebSocket]
  HA --> API[Lambda: api]
  API --> DB[(DynamoDB)]
  API -->|scan job| Q[SQS] --> W[Lambda: worker]
  EB[EventBridge schedule] --> Q
  Q -. 3 failures .-> DLQ[Dead-letter queue]
  W -->|read-only calls| AWS[(Your AWS account)]
  W --> DB
  W -->|push events| WA
  W --> SF[Step Functions] --> SNS[SNS email]
  COG[Cognito users + groups] -.-> HA
  COG -.-> WAUTH[Lambda: WS authorizer] -.-> WA
  CW[CloudWatch logs + alarms] -.-> SNS
```

**A scan, end to end:** an admin clicks *Scan now* → the API queues a job on SQS and answers `202` immediately → the worker Lambda runs every rule with read-only permissions → findings are written to DynamoDB and pushed to the browser over the WebSocket → if new HIGH or CRITICAL findings exist, Step Functions sends an email through SNS. Failed jobs retry three times and then land in a dead-letter queue.

**Stack:** Lambda (Python 3.12) · API Gateway (HTTP and WebSocket) · DynamoDB · Cognito · SQS · SNS · EventBridge · Step Functions · S3 · CloudFront · CloudWatch · Terraform · GitHub Actions · Docker

---

## 🔒 Security checks

| ID | Check | Severity |
|---|---|---|
| S3-001 | Bucket without Block Public Access | HIGH |
| S3-002 | Bucket allows plain HTTP | MEDIUM |
| NET-001 | Sensitive port open to the internet | HIGH / CRITICAL |
| NET-002 | Subnet auto-assigns public IPs | LOW |
| IAM-001 | Access key older than 90 days | MEDIUM |
| IAM-002 | Policy attached directly to a user | LOW |
| IAM-003 | User has AdministratorAccess | HIGH |
| IAM-004 | Console user without MFA | HIGH |
| ACC-001 | Root account has access keys | CRITICAL |
| ACC-002 | Root account has no MFA | CRITICAL |
| ACC-003 | No active CloudTrail | HIGH |

**Adding a rule takes one function and one test.** It is registered automatically:

```python
@rule("NET-002", "Subnet does not hand out public IPs by default")
def subnet_public_ip(ctx: ScanContext) -> list[Finding]:
    findings = []
    for region in ctx.regions:
        for subnet in ctx.client("ec2", region).describe_subnets()["Subnets"]:
            if subnet.get("MapPublicIpOnLaunch") and not subnet.get("DefaultForAz"):
                findings.append(Finding(rule_id="NET-002", severity="LOW", ...))
    return findings
```

---

## 🧠 Engineering highlights

| Decision | Why | Trade-off |
|---|---|---|
| **Serverless only** (no VPC, NAT, RDS, EKS) | Near-zero cost, nothing to patch | Lambda limit of 15 minutes per scan |
| **SQS between API and worker** | The API answers instantly with 202, with retries and a dead-letter queue | The result arrives later, so the dashboard uses a WebSocket |
| **Stable finding ID** (hash of account, rule, resource, region) | Scans are idempotent: running twice never duplicates | A renamed resource looks like "new" plus "fixed" |
| **"Fixed" only for trusted rules and regions** | A permission error must never hide a real problem | A little more bookkeeping |
| **A broken rule never stops a scan** | One failing check should not blind the others | Errors are reported per scan |
| **One IAM role per Lambda, scanner is read-only** | Small blast radius | More Terraform |
| **GitHub OIDC instead of access keys** | No long-lived credentials in GitHub | One-time bootstrap |
| **Single DynamoDB table** | One table, pay per request, TTL for connections | All findings share one partition (fine for thousands) |

More detail: [docs/DECISIONS.md](docs/DECISIONS.md)

**A real debugging story.** The first deploy from GitHub failed with `Not authorized to perform sts:AssumeRoleWithWebIdentity`. The role's trust policy looked correct. Printing the actual OIDC token claims showed that GitHub puts the owner and repository IDs into the `sub` claim (`repo:OWNER@ID/REPO@ID:environment:dev`), and that jobs using a GitHub environment send an `environment:` subject. The trust policy was extended to accept exactly those subjects for this repository and nothing else.

---

## 🔑 Security model

- **Authentication:** Amazon Cognito issues JWTs. There is no self sign-up, passwords need 12 or more characters, and MFA is optional.
- **Authorization:** the REST API checks the token **and** the role on every route. The WebSocket token is verified in a Lambda authorizer (RS256 signature, issuer, expiry, token type, app id and group). `alg: none` and tokens from other apps are rejected, and this is tested.
- **Least privilege:** every Lambda has its own IAM role. The scanner role contains only read actions.
- **CI trust:** the deploy role can only be assumed by this repository, from `main`, pull requests, or the `dev` environment.
- **Confused-deputy protection:** another account's role is scanned only if it is in the `allowed_role_arns` allow-list.
- **Frontend:** a private S3 bucket reachable only through CloudFront.
- **Accepted scanner findings are documented, not hidden.** See `.trivyignore` for each one and the reason.

| Role | Can do |
|---|---|
| `viewer` | Read findings, scans and the score |
| `admin` | Everything a viewer can, plus start scans and resolve findings |

---

## 🔌 API

All routes require a valid token. Full spec: [docs/openapi.yaml](docs/openapi.yaml)

| Route | Role | Purpose |
|---|---|---|
| `GET /me` | any | Who am I, my roles |
| `GET /findings?severity=&status=` | viewer | List findings |
| `GET /findings/{id}` | viewer | One finding, with how to fix it |
| `POST /findings/{id}/resolve` | admin | Accept a finding with a note |
| `POST /scans` | admin | Queue a scan (returns 202) |
| `GET /scans`, `GET /scans/{id}` | viewer | Scan history |
| `GET /score` | viewer | Score and counts |

WebSocket events: `scan.started`, `finding.created`, `scan.completed`, `scan.failed`

---

## ✅ Testing and CI/CD

```mermaid
flowchart LR
  P[Push or PR] --> L[ruff lint]
  L --> T[pytest + moto<br/>coverage gate 85%]
  T --> V[terraform fmt + validate]
  V --> S[Trivy scan]
  S -->|merge to main| D[Deploy via OIDC]
  D --> PL[terraform plan] --> A[terraform apply]
```

- **47 tests** with pytest and moto cover the rules, API roles, JWT edge cases, the worker and idempotency. No real AWS account is touched.
- **Coverage** is about 89% of the API and scanner code. The build fails below 85%.
- **Trivy** scans the repository for vulnerabilities, misconfigurations and secrets.
- **Docker Compose** runs the same tests and lint in a container: `docker compose run --rm test` and `docker compose run --rm lint`.

---

## 🚀 Quick start

**Needs:** an AWS account, AWS CLI configured, Terraform 1.6+, Python 3.10+. Full guide with troubleshooting: [docs/DEPLOY.md](docs/DEPLOY.md)

```powershell
# 1. Tests
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest -q --cov=app/api --cov=app/scanner --cov-fail-under=85

# 2. Bootstrap once: state bucket, lock table, GitHub login role
cd terraform\bootstrap
terraform init
terraform apply
cd ..\..

# 3. Build and deploy
python scripts\package.py
cd terraform
terraform init -backend-config="bucket=<state_bucket from step 2>"
terraform apply "-var-file=envs/dev.tfvars" "-var=alert_email=you@example.com"
cd ..

# 4. Create your login (password: 12 or more characters)
.\scripts\create_user.ps1 -PoolId <user_pool_id> -Email you@example.com -Group admin
```

Open the `dashboard_url` output, sign in, and click **Scan now**. Confirm the SNS email to receive alerts.

**Deploy from GitHub (optional):** add the secrets `AWS_DEPLOY_ROLE_ARN`, `TF_STATE_BUCKET` and `ALERT_EMAIL`, and create an environment named `dev`. Every push to `main` that changes `app/`, `terraform/` or `frontend/` then deploys through OIDC.

**Clean up:**

```powershell
cd terraform
terraform destroy "-var-file=envs/dev.tfvars" "-var=alert_email=you@example.com"
cd bootstrap
terraform destroy
```

---

## 📂 Project structure

```
cloudguard-aws/
├── app/
│   ├── api/            # REST handlers, worker, WebSocket, auth, store
│   ├── scanner/        # runner, registry, models
│   │   └── rules/      # one file per area: s3, network, iam, account
│   └── tests/
├── frontend/           # dashboard (HTML, CSS, JS)
├── terraform/          # infrastructure, envs/dev.tfvars, envs/prod.tfvars, bootstrap/
├── docker/             # development image
├── scripts/            # Lambda packaging, user creation
├── screenshots/
├── .github/workflows/  # ci.yml, deploy.yml
└── docs/               # DEPLOY.md, DECISIONS.md, openapi.yaml
```

---

## ⚠️ Limitations

- Scans one account per request, with a fixed rule set. It is not a replacement for AWS Security Hub or AWS Config.
- Findings live in one DynamoDB partition, which is fine for thousands of findings, not millions.
- Login uses the Cognito password flow. A production system should use the hosted UI with PKCE.
- The CI deploy role is broad (PowerUserAccess plus IAM limited to `cloudguard-*` roles) and should be tightened for production.

## 🗺️ Next

More rules (KMS key rotation, RDS public access, EBS encryption) · Cognito hosted UI with PKCE · tighter deploy role · separate `prod` state · AWS WAF in front of CloudFront · demo video

---

## 📚 Documentation

| Doc | What is in it |
|---|---|
| [docs/DEPLOY.md](docs/DEPLOY.md) | Step-by-step deploy, cleanup and troubleshooting |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions, trade-offs and known gaps |
| [docs/openapi.yaml](docs/openapi.yaml) | REST API specification |

## 🔗 Related project

[**Cloud Cost Optimization on AWS**](https://github.com/subhajitajodhya-dotcom/cloud-cost-optimization-aws): Terraform, Docker, Prometheus, Grafana and PowerShell automation to monitor and reduce AWS cost. CloudGuard complements it: that project optimizes cost and monitors infrastructure, and CloudGuard secures it.

## 👨‍💻 Author

**Subhajit Dey** · [GitHub](https://github.com/subhajitajodhya-dotcom)

# Cloud Infrastructure Security Scanner

[![CI](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/ci.yml)
[![Terraform security scan](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/security-scan.yml/badge.svg?branch=main)](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/security-scan.yml)
[![Public demo](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/demo.yml/badge.svg?branch=main)](https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner/actions/workflows/demo.yml)

Finds security problems in Terraform code for AWS before it is deployed. It runs [Checkov](https://www.checkov.io) together with custom Python rules, rates each problem, explains how to fix it, and shows how the score changes once you do.

**[Try the public demo](https://gauthaminp.github.io/Cloud-Infrastructure-Security-Scanner/)**, which shows sample results for an insecure setup and its fixed version.

![The findings page: a score of 10 out of 100, a map of the problem lines in each file, and a finding with its fix](docs/screenshots/findings.png)

Everything runs on your computer. Uploaded code is stored in a local SQLite file and is not sent anywhere.

## Screenshots

**Compare the score before and after your fixes**

![The compare page: the score rises from 10 to 97, with findings by severity before and after](docs/screenshots/compare.png)

**Upload your own files**

![The upload page, which takes Terraform files, a folder or a zip](docs/screenshots/upload.png)

**Download a report**

<img src="docs/screenshots/report.png" alt="The first page of a PDF report, listing critical findings with the code that fixes them" width="640">

## Run it

With Docker:

```sh
docker compose up --build
```

Open <http://localhost:8000>, then upload `.tf` files, a folder or a `.zip`, or try one of the samples.

Without Docker you need Python 3.12 or newer and Node.js 22:

```sh
cd frontend && npm ci && npm run build && cd ../backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.server:app
```

While you work on the dashboard, run `npm run dev` in `frontend` next to the server.

### Command line

```sh
cd backend
python -m app.cli ../samples/insecure                                  # print the findings
python -m app.cli ../samples/insecure --format pdf --output report.pdf # write a report
python -m app.cli path/to/terraform --fail-on high                     # use as a gate in CI
```

It exits with 0 when the code passes, 1 when a finding is at or above `--fail-on`, and 2 when the scan is incomplete. Reports come as `pdf`, `md`, `json` and `sarif`.

## What it checks

| Area | Custom rules |
| --- | --- |
| IAM | Full administrator policies, service wildcards on all resources, privilege escalation, `Allow` with `NotAction`, roles anyone can assume, attached `AdministratorAccess`, long-lived access keys |
| Storage | Public bucket ACLs and policies, missing or partial public access blocks, public databases, unencrypted databases and disks |
| Network | SSH, RDP, database or all ports open to the internet, other open ports, unrestricted outbound traffic, public instance addresses, plain HTTP load balancers |
| Secrets | Passwords and AWS keys in code, instances that allow IMDSv1 |

Checkov adds its several hundred AWS checks. When both engines report the same problem, it is listed once and names both rules.

### Severity and score

The free version of Checkov does not rate its findings, so the severities are this project's own. They are set in [`catalog.py`](backend/app/scanner/catalog.py) and [`rules.py`](backend/app/scanner/rules.py). A Checkov check that is not in the catalog gets a severity from the words in its name.

Each finding costs points: critical 25, high 10, medium 4, low 1, info 0. The score is `100 × e^(−points / 150)`. While a critical problem is open the score cannot pass 49, and with an open high one it cannot pass 79. The two samples score 10 and 97.

### Limits

- It reads code and does not run Terraform. Variable defaults, `terraform.tfvars`, `*.auto.tfvars` and locals are followed. The custom rules cannot follow function calls, module inputs or values known only at deploy time.
- Modules from a registry or from Git are not downloaded, so their contents are not checked.
- The custom rules and the severity catalog cover AWS only.
- There is no login. Docker makes it available to your own computer only, so do not expose it to a network.

## How it fits together

```
samples/           the same example shop, insecure and fixed
backend/app/
  main.py          FastAPI endpoints (interactive docs at /docs)
  files.py         upload checks: size, type, unsafe paths, zip bombs
  scanner/
    parser.py      reads Terraform and resolves variables
    policies.py    reads IAM statements in any notation
    rules.py       custom rules with advice
    checkov.py     runs Checkov
    catalog.py     severity and advice for Checkov checks
    engine.py      merges both results, compares two scans
    score.py       the score
  reports.py       PDF, Markdown, JSON and SARIF
  cli.py           command line
  demo.py          sample results for the public demo
frontend/          React dashboard
.github/workflows/ tests, security gate, demo publishing
```

To add a rule, describe it in `RULES`, write a function that yields a `Hit`, add the function to `run`, and test it in `tests/test_rules.py`.

## Tests

```sh
cd backend && pytest && ruff check .
cd frontend && npm test
```

GitHub Actions runs these on every push, along with `terraform validate` on both samples, a Docker build, and the scanner itself as a gate: the fixed sample must pass and the insecure one must fail.

## Public demo

`demo.yml` publishes a static version of the dashboard with real results for both samples to GitHub Pages, which is free for public repositories. In a copy of this repository, turn it on once under **Settings > Pages > Source: GitHub Actions**. To build it yourself:

```sh
cd backend && python -m app.demo ../frontend/demo-public/demo
cd ../frontend && npm run build:demo   # the site is in dist-demo
```

## Next steps

Azure and Google Cloud rules, compliance framework mapping (CIS, NIST, PCI DSS), and pull requests that apply the fixes.

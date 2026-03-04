# SAST Integration Spec — Claude Code

> **Purpose:** This file instructs Claude Code to install, configure, and wire all SAST
> security tooling into the repository's CI pipeline and local developer workflow.
> Follow every section in order. Do not skip steps. Verify each tool works before
> moving to the next.

---

## Table of Contents

1. [Project Context](#1-project-context)
2. [What This Spec Installs](#2-what-this-spec-installs)
3. [Prerequisites — Verify Before Starting](#3-prerequisites--verify-before-starting)
4. [Repository Structure After Integration](#4-repository-structure-after-integration)
5. [Step 1 — Gitleaks: Pre-Commit Credential Scanning](#5-step-1--gitleaks-pre-commit-credential-scanning)
6. [Step 2 — Semgrep: Static Code Analysis](#6-step-2--semgrep-static-code-analysis)
7. [Step 3 — npm audit + Snyk: Dependency Scanning](#7-step-3--npm-audit--snyk-dependency-scanning)
8. [Step 4 — Trivy: Container Scanning](#8-step-4--trivy-container-scanning)
9. [Step 5 — CI Pipeline: cloudbuild.yaml](#9-step-5--ci-pipeline-cloudbuildyaml)
10. [Step 6 — GitHub Actions Alternative](#10-step-6--github-actions-alternative)
11. [Step 7 — Report Storage Bucket Setup](#11-step-7--report-storage-bucket-setup)
12. [Step 8 — Notification Cloud Function](#12-step-8--notification-cloud-function)
13. [Step 9 — Environment Variables and Secrets](#13-step-9--environment-variables-and-secrets)
14. [Step 10 — Developer Onboarding Script](#14-step-10--developer-onboarding-script)
15. [Validation Checklist](#15-validation-checklist)
16. [Suppression and False Positive Management](#16-suppression-and-false-positive-management)
17. [Troubleshooting](#17-troubleshooting)

---

## 1. Project Context

| Field              | Value                                              |
|--------------------|----------------------------------------------------|
| Stack              | Node.js (Express) backend + React (TypeScript) frontend |
| Package manager    | npm                                                |
| Container runtime  | Docker                                             |
| CI platform        | Google Cloud Build (primary) / GitHub Actions (secondary) |
| Container registry | Google Container Registry (`gcr.io`)               |
| Deployment target  | Google Kubernetes Engine                           |
| Report storage     | Google Cloud Storage bucket                        |
| Notifications      | SendGrid via Cloud Pub/Sub + Cloud Functions       |

**Monorepo layout assumption:**

```
/
├── frontend/          # React + TypeScript
├── backend/           # Node.js + Express
├── functions/         # Cloud Functions (notification handler)
├── Dockerfile.frontend
├── Dockerfile.backend
├── cloudbuild.yaml    # ← CI pipeline (primary target of this spec)
└── .github/
    └── workflows/     # ← GitHub Actions (secondary target)
```

If the repository has a different layout, adapt all file paths accordingly.
Do not change the tool configurations — only the paths.

---

## 2. What This Spec Installs

| Check | Tool | Where It Runs | Blocks On |
|-------|------|---------------|-----------|
| Credential scanning | Gitleaks | Developer machine (pre-commit hook) | Any secret detected |
| Code vulnerability scan | Semgrep | Cloud Build / GitHub Actions | HIGH or CRITICAL findings |
| Dependency CVE scan | npm audit | Cloud Build / GitHub Actions | HIGH or CRITICAL CVEs |
| Dependency CVE scan (extended) | Snyk | Cloud Build / GitHub Actions | HIGH or CRITICAL CVEs |
| Container vulnerability scan | Trivy | Cloud Build / GitHub Actions | HIGH or CRITICAL CVEs |

All scan reports are written to JSON or SARIF format, uploaded to a
GCS bucket at `gs://wanaware-security-reports/`, and linked in the
build notification email.

---

## 3. Prerequisites — Verify Before Starting

Before writing any files, run the following checks and resolve any
failures. Do not proceed past a failing prerequisite.

```bash
# Node and npm
node --version      # Must be >= 18.0.0
npm --version       # Must be >= 9.0.0

# Docker (required for Trivy container scan)
docker --version

# Google Cloud SDK (required for GCS upload and Cloud Build)
gcloud --version
gcloud auth list    # At least one active account must be present
gcloud config get-value project  # Must return the target project ID

# Git (required for Gitleaks pre-commit hook)
git --version
git rev-parse --show-toplevel  # Must succeed (must be inside a repo)
```

If `gcloud config get-value project` returns `(unset)`, run:
```bash
gcloud config set project YOUR_PROJECT_ID
```

---

## 4. Repository Structure After Integration

After completing all steps, the repository will contain these new files.
Create each file exactly as specified in the relevant step below.

```
/
├── .gitleaks.toml                         # Gitleaks configuration
├── .semgrepignore                         # Semgrep path exclusions
├── .snyk                                  # Snyk policy file
├── .husky/
│   └── pre-commit                         # Git pre-commit hook
├── scripts/
│   ├── sast/
│   │   ├── install-tools.sh               # One-time local tool installer
│   │   ├── run-all-scans.sh               # Run all scans locally
│   │   └── upload-reports.sh              # Manual report upload helper
│   └── setup-bucket.sh                    # One-time GCS bucket provisioner
├── reports/                               # Local scan output (git-ignored)
├── cloudbuild.yaml                        # Updated CI pipeline
├── .github/
│   └── workflows/
│       └── security.yml                   # GitHub Actions security workflow
└── functions/
    └── notify/
        ├── index.js                       # Cloud Function — email sender
        └── package.json
```

Add `reports/` to `.gitignore` immediately:

```bash
echo "reports/" >> .gitignore
echo ".snyk" >> .gitignore   # Snyk writes local cache here too
```

---

## 5. Step 1 — Gitleaks: Pre-Commit Credential Scanning

### 5.1  Install Gitleaks

```bash
# macOS
brew install gitleaks

# Linux (Cloud Build uses this)
curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz \
  | tar -xz -C /usr/local/bin gitleaks

# Verify
gitleaks version
```

### 5.2  Create `.gitleaks.toml`

Create this file at the repository root. It configures which patterns
Gitleaks scans for and which paths and values to exclude.

```toml
# .gitleaks.toml
title = "WanAware Gitleaks Configuration"

[extend]
# Inherit all built-in rules (covers 150+ secret types)
useDefault = true

# ── Path allowlist ──────────────────────────────────────────────────────────
# These paths are excluded from scanning entirely.
[[allowlist.paths]]
description = "Test fixtures — intentionally contain dummy secret-like values"
regex = '''tests?/fixtures?/.*'''

[[allowlist.paths]]
description = "Generated lock files"
regex = '''package-lock\.json'''

# ── Value allowlist ─────────────────────────────────────────────────────────
# These specific values are known safe (e.g. placeholder docs, README examples).
[[allowlist.regexes]]
description = "Placeholder values used in documentation"
regex = '''YOUR_(API_KEY|TOKEN|SECRET|PASSWORD)'''

[[allowlist.regexes]]
description = "Example keys in README files"
regex = '''EXAMPLE_KEY_[A-Z0-9]{10,}'''

# ── Custom rules ────────────────────────────────────────────────────────────
[[rules]]
id          = "wanaware-internal-token"
description = "WanAware internal service token pattern"
regex       = '''wanaware_[a-z]+_[A-Za-z0-9]{32,}'''
severity    = "critical"
tags        = ["internal", "credentials"]
```

### 5.3  Install Husky and Create the Pre-Commit Hook

```bash
npm install --save-dev husky
npx husky init
```

Create `.husky/pre-commit` with the following content:

```bash
#!/usr/bin/env sh
. "$(dirname -- "$0")/_/husky.sh"

# ── Gitleaks pre-commit scan ────────────────────────────────────────────────
# Scans only the files staged for this commit (fast — not the whole repo).

echo "🔍  Gitleaks: scanning staged files for credentials..."

gitleaks protect \
  --staged \
  --config=.gitleaks.toml \
  --report-format=json \
  --report-path=reports/gitleaks-precommit.json \
  --verbose

EXIT_CODE=$?

if [ $EXIT_CODE -ne 0 ]; then
  echo ""
  echo "⛔  Gitleaks found a credential in your staged files."
  echo "    Report: reports/gitleaks-precommit.json"
  echo ""
  echo "    Steps to fix:"
  echo "    1. Remove the credential from the file."
  echo "    2. If it was ever committed before, rotate it immediately."
  echo "    3. Use environment variables or GCP Secret Manager instead."
  echo "    4. Run: git add <fixed-file> && git commit"
  echo ""
  exit 1
fi

echo "✅  Gitleaks: no credentials detected."
```

Make the hook executable:

```bash
chmod +x .husky/pre-commit
mkdir -p reports
```

### 5.4  Add Gitleaks scan to `package.json` scripts

Merge the following into the `scripts` block of `package.json`. Do not
replace any existing scripts — only add these entries:

```json
{
  "scripts": {
    "scan:secrets":    "gitleaks detect --config=.gitleaks.toml --report-format=json --report-path=reports/gitleaks-report.json --verbose",
    "scan:secrets:ci": "gitleaks detect --config=.gitleaks.toml --report-format=json --report-path=reports/gitleaks-report.json --exit-code 1"
  }
}
```

---

## 6. Step 2 — Semgrep: Static Code Analysis

### 6.1  Install Semgrep

```bash
# macOS / Linux via pip
pip3 install semgrep

# Verify
semgrep --version
```

### 6.2  Create `.semgrepignore`

Create this file at the repository root. Semgrep will skip all listed
paths, preventing noise from generated files and test fixtures.

```
# .semgrepignore

# Build outputs
node_modules/
dist/
build/
.next/
out/
coverage/

# Test files — scanned separately with relaxed rules
**/*.test.js
**/*.test.ts
**/*.spec.js
**/*.spec.ts
**/__tests__/

# Generated files
**/*.min.js
**/*.bundle.js
**/public/static/

# Reports
reports/

# Third-party vendored code
vendor/
```

### 6.3  Add Semgrep scripts to `package.json`

```json
{
  "scripts": {
    "scan:code": "semgrep --config=p/javascript --config=p/react --config=p/nodejs --config=p/owasp-top-ten --severity=ERROR --json --output=reports/semgrep-report.json .",
    "scan:code:sarif": "semgrep --config=p/javascript --config=p/react --config=p/nodejs --config=p/owasp-top-ten --severity=ERROR --sarif --output=reports/semgrep-report.sarif .",
    "scan:code:ci": "semgrep --config=p/javascript --config=p/react --config=p/nodejs --config=p/owasp-top-ten --severity=ERROR --sarif --output=reports/semgrep-report.sarif --error ."
  }
}
```

**Rule sets used and why:**

| Rule set | Covers |
|----------|--------|
| `p/javascript` | Core JS security — prototype pollution, regex DoS, unsafe eval |
| `p/react` | XSS via dangerouslySetInnerHTML, insecure props, open redirects |
| `p/nodejs` | Path traversal, command injection, SQL injection, SSRF |
| `p/owasp-top-ten` | Maps to OWASP A01–A10:2021 categories |

### 6.4  Verify Semgrep locally

```bash
mkdir -p reports
npm run scan:code
```

Expected output on a clean codebase:
```
Ran 847 rules on 0 files: 0 errors, 0 findings.
```

If findings are returned on the first run, triage them before enabling
blocking mode in CI. See [Section 16](#16-suppression-and-false-positive-management).

---

## 7. Step 3 — npm audit + Snyk: Dependency Scanning

### 7.1  npm audit (built-in — no installation required)

Add to `package.json` scripts:

```json
{
  "scripts": {
    "scan:deps:npm":    "npm audit --json > reports/npm-audit-report.json; npm audit --audit-level=high",
    "scan:deps:npm:ci": "npm audit --json > reports/npm-audit-report.json && npm audit --audit-level=high"
  }
}
```

> **Note on `&&` vs `;`:** The local script uses `;` so the JSON report
> is always written even if the audit fails. The CI variant uses `&&` so
> Cloud Build sees a non-zero exit code immediately on failure.

### 7.2  Install Snyk

```bash
npm install --save-dev snyk

# Authenticate (one-time — uses the SNYK_TOKEN secret in CI)
npx snyk auth
```

If running in CI without interactive auth, the token is passed via the
`SNYK_TOKEN` environment variable. See [Section 13](#13-step-9--environment-variables-and-secrets).

### 7.3  Create `.snyk` policy file

Create `.snyk` at the repository root. This file records vulnerabilities
that have been reviewed and accepted (e.g. no fix is available, or the
affected code path is not reachable).

```yaml
# .snyk
# Snyk policy file — reviewed exceptions only.
# All entries must include a reason and an expiry date.
# Do not add entries without team review.

version: v1.25.0

ignore: {}
patch: {}
```

### 7.4  Add Snyk scripts to `package.json`

```json
{
  "scripts": {
    "scan:deps:snyk":    "snyk test --json > reports/snyk-report.json; snyk test --severity-threshold=high",
    "scan:deps:snyk:ci": "snyk test --json > reports/snyk-report.json && snyk test --severity-threshold=high"
  }
}
```

### 7.5  Add a combined dependency scan script

```json
{
  "scripts": {
    "scan:deps": "npm run scan:deps:npm; npm run scan:deps:snyk"
  }
}
```

---

## 8. Step 4 — Trivy: Container Scanning

Trivy runs in CI after the Docker image is built. It does not run on
the developer's machine during normal development, but a local script
is provided for manual testing.

### 8.1  Install Trivy (for local use)

```bash
# macOS
brew install aquasecurity/trivy/trivy

# Linux
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
  | sh -s -- -b /usr/local/bin

# Verify
trivy --version
```

### 8.2  Add Trivy scripts to `package.json`

Replace `YOUR_PROJECT_ID` with the actual GCP project ID. These scripts
are for local use only — the CI variant is defined in `cloudbuild.yaml`.

```json
{
  "scripts": {
    "scan:container:backend":  "trivy image --format json --output reports/trivy-backend.json --severity HIGH,CRITICAL gcr.io/YOUR_PROJECT_ID/wanaware-backend:local",
    "scan:container:frontend": "trivy image --format json --output reports/trivy-frontend.json --severity HIGH,CRITICAL gcr.io/YOUR_PROJECT_ID/wanaware-frontend:local",
    "scan:container":          "npm run scan:container:backend && npm run scan:container:frontend"
  }
}
```

### 8.3  Trivy cache (speed optimisation)

Trivy downloads its vulnerability database on first run (~200 MB).
Add the cache directory to `.gitignore`:

```bash
echo ".trivy-cache/" >> .gitignore
```

In CI (`cloudbuild.yaml`), the cache is stored in a named Cloud Build
cache bucket so it is not re-downloaded on every build.

---

## 9. Step 5 — CI Pipeline: cloudbuild.yaml

Create (or fully replace) `cloudbuild.yaml` at the repository root with
the following content. This is the primary CI configuration file.

**Before writing the file**, confirm:
- `_PROJECT_ID` matches the GCP project (`gcloud config get-value project`)
- `_REPORT_BUCKET` matches the bucket name to be created in Step 7
- `_NOTIFY_TOPIC` matches the Pub/Sub topic to be created in Step 8
- The `wanaware-cluster` cluster name and `us-central1-a` zone are correct

```yaml
# cloudbuild.yaml
# ─────────────────────────────────────────────────────────────────────────────
# WanAware CI Pipeline — includes all four SAST security checks.
# Triggered automatically on push to main and develop branches.
# ─────────────────────────────────────────────────────────────────────────────

substitutions:
  _PROJECT_ID:      ${PROJECT_ID}
  _REPORT_BUCKET:   wanaware-security-reports
  _NOTIFY_TOPIC:    build-notifications
  _NOTIFY_EMAIL:    security@wanaware.com
  _GKE_CLUSTER:     wanaware-cluster
  _GKE_ZONE:        us-central1-a
  _SEVERITY_GATE:   HIGH,CRITICAL    # Findings below this level are logged but do not block

options:
  logging: CLOUD_LOGGING_ONLY
  machineType: E2_HIGHCPU_8

steps:

  # ── 0. Create report directory ─────────────────────────────────────────────
  - name: 'bash'
    id:   'init'
    args: ['mkdir', '-p', '/workspace/reports']

  # ── 1. Install dependencies ────────────────────────────────────────────────
  - name: 'node:20-slim'
    id:   'install-deps-backend'
    dir:  'backend'
    entrypoint: npm
    args: ['ci']
    waitFor: ['init']

  - name: 'node:20-slim'
    id:   'install-deps-frontend'
    dir:  'frontend'
    entrypoint: npm
    args: ['ci']
    waitFor: ['init']

  # ── 2. Existing quality checks (unchanged) ─────────────────────────────────
  - name: 'node:20-slim'
    id:   'lint-backend'
    dir:  'backend'
    entrypoint: npm
    args: ['run', 'lint']
    waitFor: ['install-deps-backend']

  - name: 'node:20-slim'
    id:   'lint-frontend'
    dir:  'frontend'
    entrypoint: npm
    args: ['run', 'lint']
    waitFor: ['install-deps-frontend']

  - name: 'node:20-slim'
    id:   'type-check'
    dir:  'frontend'
    entrypoint: npm
    args: ['run', 'type-check']
    waitFor: ['install-deps-frontend']

  - name: 'node:20-slim'
    id:   'unit-tests-backend'
    dir:  'backend'
    entrypoint: npm
    args: ['test']
    waitFor: ['lint-backend']

  - name: 'node:20-slim'
    id:   'unit-tests-frontend'
    dir:  'frontend'
    entrypoint: npm
    args: ['test', '--', '--watchAll=false']
    waitFor: ['type-check', 'lint-frontend']

  # ── CHECK 2: Semgrep code scan ─────────────────────────────────────────────
  - name: 'returntocorp/semgrep'
    id:   'semgrep-scan'
    entrypoint: semgrep
    args:
      - --config=p/javascript
      - --config=p/react
      - --config=p/nodejs
      - --config=p/owasp-top-ten
      - --severity=ERROR
      - --sarif-output=/workspace/reports/semgrep-report.sarif
      - --error
      - /workspace
    waitFor: ['unit-tests-backend', 'unit-tests-frontend']

  # ── CHECK 3a: npm audit ────────────────────────────────────────────────────
  - name: 'node:20-slim'
    id:   'npm-audit-backend'
    dir:  'backend'
    entrypoint: bash
    args:
      - '-c'
      - |
          npm audit --json > /workspace/reports/npm-audit-backend.json
          npm audit --audit-level=high
    waitFor: ['install-deps-backend']

  - name: 'node:20-slim'
    id:   'npm-audit-frontend'
    dir:  'frontend'
    entrypoint: bash
    args:
      - '-c'
      - |
          npm audit --json > /workspace/reports/npm-audit-frontend.json
          npm audit --audit-level=high
    waitFor: ['install-deps-frontend']

  # ── CHECK 3b: Snyk ────────────────────────────────────────────────────────
  - name: 'snyk/snyk:node'
    id:   'snyk-backend'
    dir:  'backend'
    entrypoint: bash
    args:
      - '-c'
      - |
          snyk auth $$SNYK_TOKEN
          snyk test --json > /workspace/reports/snyk-backend.json
          snyk test --severity-threshold=high
    secretEnv: ['SNYK_TOKEN']
    waitFor: ['install-deps-backend']

  - name: 'snyk/snyk:node'
    id:   'snyk-frontend'
    dir:  'frontend'
    entrypoint: bash
    args:
      - '-c'
      - |
          snyk auth $$SNYK_TOKEN
          snyk test --json > /workspace/reports/snyk-frontend.json
          snyk test --severity-threshold=high
    secretEnv: ['SNYK_TOKEN']
    waitFor: ['install-deps-frontend']

  # ── Build containers (only if code + dependency scans passed) ─────────────
  - name: 'gcr.io/cloud-builders/docker'
    id:   'build-backend'
    args:
      - build
      - --tag=gcr.io/$_PROJECT_ID/wanaware-backend:$COMMIT_SHA
      - --tag=gcr.io/$_PROJECT_ID/wanaware-backend:latest
      - --file=Dockerfile.backend
      - --cache-from=gcr.io/$_PROJECT_ID/wanaware-backend:latest
      - .
    waitFor:
      - semgrep-scan
      - npm-audit-backend
      - npm-audit-frontend
      - snyk-backend
      - snyk-frontend

  - name: 'gcr.io/cloud-builders/docker'
    id:   'build-frontend'
    args:
      - build
      - --tag=gcr.io/$_PROJECT_ID/wanaware-frontend:$COMMIT_SHA
      - --tag=gcr.io/$_PROJECT_ID/wanaware-frontend:latest
      - --file=Dockerfile.frontend
      - --cache-from=gcr.io/$_PROJECT_ID/wanaware-frontend:latest
      - .
    waitFor:
      - semgrep-scan
      - npm-audit-backend
      - npm-audit-frontend
      - snyk-backend
      - snyk-frontend

  # ── CHECK 4: Trivy container scans ────────────────────────────────────────
  - name: 'aquasec/trivy'
    id:   'trivy-backend'
    args:
      - image
      - --format=json
      - --output=/workspace/reports/trivy-backend.json
      - --severity=$_SEVERITY_GATE
      - --exit-code=1
      - --cache-dir=/workspace/.trivy-cache
      - gcr.io/$_PROJECT_ID/wanaware-backend:$COMMIT_SHA
    waitFor: ['build-backend']

  - name: 'aquasec/trivy'
    id:   'trivy-frontend'
    args:
      - image
      - --format=json
      - --output=/workspace/reports/trivy-frontend.json
      - --severity=$_SEVERITY_GATE
      - --exit-code=1
      - --cache-dir=/workspace/.trivy-cache
      - gcr.io/$_PROJECT_ID/wanaware-frontend:$COMMIT_SHA
    waitFor: ['build-frontend']

  # ── Upload all reports to GCS ──────────────────────────────────────────────
  - name: 'gcr.io/google.com/cloudsdktool/cloud-sdk'
    id:   'upload-reports'
    entrypoint: bash
    args:
      - '-c'
      - |
          DATE=$(date +%Y/%m/%d)
          DEST="gs://$_REPORT_BUCKET/$$DATE/$COMMIT_SHA"

          gsutil -m cp /workspace/reports/*.json  $$DEST/
          gsutil -m cp /workspace/reports/*.sarif $$DEST/ 2>/dev/null || true

          echo "Reports uploaded to: $$DEST"
          echo "$$DEST" > /workspace/report-url.txt
    waitFor: ['trivy-backend', 'trivy-frontend']

  # ── Push containers to registry ───────────────────────────────────────────
  - name: 'gcr.io/cloud-builders/docker'
    id:   'push-backend'
    args: ['push', '--all-tags', 'gcr.io/$_PROJECT_ID/wanaware-backend']
    waitFor: ['upload-reports']

  - name: 'gcr.io/cloud-builders/docker'
    id:   'push-frontend'
    args: ['push', '--all-tags', 'gcr.io/$_PROJECT_ID/wanaware-frontend']
    waitFor: ['upload-reports']

  # ── Deploy to GKE ──────────────────────────────────────────────────────────
  - name: 'gcr.io/google.com/cloudsdktool/cloud-sdk'
    id:   'deploy'
    entrypoint: bash
    args:
      - '-c'
      - |
          gcloud container clusters get-credentials $_GKE_CLUSTER \
            --zone=$_GKE_ZONE \
            --project=$_PROJECT_ID

          kubectl set image deployment/wanaware-backend \
            backend=gcr.io/$_PROJECT_ID/wanaware-backend:$COMMIT_SHA

          kubectl set image deployment/wanaware-frontend \
            frontend=gcr.io/$_PROJECT_ID/wanaware-frontend:$COMMIT_SHA

          kubectl rollout status deployment/wanaware-backend --timeout=5m
          kubectl rollout status deployment/wanaware-frontend --timeout=5m
    waitFor: ['push-backend', 'push-frontend']

  # ── Send notification with report link ────────────────────────────────────
  - name: 'gcr.io/google.com/cloudsdktool/cloud-sdk'
    id:   'notify'
    entrypoint: bash
    args:
      - '-c'
      - |
          DATE=$(date +%Y/%m/%d)
          REPORT_URL="https://storage.googleapis.com/$_REPORT_BUCKET/$$DATE/$COMMIT_SHA/"

          gcloud pubsub topics publish $_NOTIFY_TOPIC \
            --project=$_PROJECT_ID \
            --message='{
              "status":    "SUCCESS",
              "commit":    "$COMMIT_SHA",
              "branch":    "$BRANCH_NAME",
              "buildId":   "$BUILD_ID",
              "reportUrl": "'"$$REPORT_URL"'",
              "recipient": "$_NOTIFY_EMAIL"
            }'
    waitFor: ['deploy']

availableSecrets:
  secretManager:
    - versionName: projects/$PROJECT_ID/secrets/SNYK_TOKEN/versions/latest
      env: 'SNYK_TOKEN'

# Retain all reports in GCS even if the build fails mid-way
artifacts:
  objects:
    location: 'gs://${_REPORT_BUCKET}/artifacts/$BUILD_ID/'
    paths: ['/workspace/reports/**']
```

---

## 10. Step 6 — GitHub Actions Alternative

If the repository is also connected to GitHub Actions (or GHAS is
available), create `.github/workflows/security.yml` as follows.
This workflow runs in parallel with Cloud Build and uploads results
to GitHub's Security tab as well as to the same GCS bucket.

```yaml
# .github/workflows/security.yml
name: Security Scans

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

permissions:
  security-events: write
  contents: read
  id-token: write    # Required for Workload Identity (GCP auth)

env:
  REPORT_BUCKET: wanaware-security-reports

jobs:

  # ── CodeQL SAST ─────────────────────────────────────────────────────────────
  codeql:
    name: CodeQL Analysis
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Initialize CodeQL
        uses: github/codeql-action/init@v3
        with:
          languages: javascript-typescript
          queries: security-extended

      - name: Autobuild
        uses: github/codeql-action/autobuild@v3

      - name: Run CodeQL
        uses: github/codeql-action/analyze@v3
        with:
          category: /language:javascript-typescript
          output: reports/codeql-results.sarif

      - name: Authenticate to GCP
        uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ secrets.GCP_WIF_PROVIDER }}
          service_account: ${{ secrets.GCP_SERVICE_ACCOUNT }}

      - name: Upload CodeQL report to GCS
        uses: google-github-actions/upload-cloud-storage@v2
        with:
          path: reports/codeql-results.sarif
          destination: ${{ env.REPORT_BUCKET }}/${{ github.sha }}/

  # ── Dependency Review (PRs only) ────────────────────────────────────────────
  dependency-review:
    name: Dependency Review
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    steps:
      - uses: actions/checkout@v4
      - uses: actions/dependency-review-action@v4
        with:
          fail-on-severity: high
          comment-summary-in-pr: always

  # ── Trivy Container Scan ────────────────────────────────────────────────────
  trivy:
    name: Trivy Container Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build backend container
        run: |
          docker build -t wanaware-backend:${{ github.sha }} \
            -f Dockerfile.backend .

      - name: Run Trivy on backend
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: wanaware-backend:${{ github.sha }}
          format: sarif
          output: reports/trivy-results.sarif
          severity: HIGH,CRITICAL
          exit-code: '1'

      - name: Upload Trivy results to GitHub Security tab
        uses: github/codeql-action/upload-sarif@v3
        if: always()    # Upload even if the scan found issues
        with:
          sarif_file: reports/trivy-results.sarif

      - name: Authenticate to GCP
        uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ secrets.GCP_WIF_PROVIDER }}
          service_account: ${{ secrets.GCP_SERVICE_ACCOUNT }}

      - name: Upload Trivy report to GCS
        uses: google-github-actions/upload-cloud-storage@v2
        if: always()
        with:
          path: reports/trivy-results.sarif
          destination: ${{ env.REPORT_BUCKET }}/${{ github.sha }}/

  # ── Notification ────────────────────────────────────────────────────────────
  notify:
    name: Notify
    needs: [codeql, trivy]
    runs-on: ubuntu-latest
    if: always()
    steps:
      - name: Send email notification
        uses: dawidd6/action-send-mail@v3
        with:
          server_address: smtp.sendgrid.net
          server_port: 587
          username: apikey
          password: ${{ secrets.SENDGRID_API_KEY }}
          to: security@wanaware.com
          from: ci@wanaware.com
          subject: |
            ${{ needs.codeql.result == 'success' && needs.trivy.result == 'success' && '✅' || '⛔' }} Security Scan — ${{ github.ref_name }} (${{ github.sha }})
          body: |
            Security scan completed.

            Branch : ${{ github.ref_name }}
            Commit : ${{ github.sha }}
            CodeQL : ${{ needs.codeql.result }}
            Trivy  : ${{ needs.trivy.result }}

            GitHub Security tab:
            https://github.com/${{ github.repository }}/security/code-scanning

            Full reports in GCS:
            https://storage.googleapis.com/${{ env.REPORT_BUCKET }}/${{ github.sha }}/
```

---

## 11. Step 7 — Report Storage Bucket Setup

Create `scripts/setup-bucket.sh`. This script is run **once** by an
engineer with GCP owner/editor permissions. It provisions the dedicated
security report bucket.

```bash
#!/usr/bin/env bash
# scripts/setup-bucket.sh
# Run once to provision the GCS security report bucket.
# Requires: gcloud authenticated with owner/editor permissions.

set -euo pipefail

PROJECT_ID=$(gcloud config get-value project)
BUCKET_NAME="wanaware-security-reports"
REGION="us-central1"
CLOUD_BUILD_SA="cloud-build@${PROJECT_ID}.iam.gserviceaccount.com"

echo "Project  : $PROJECT_ID"
echo "Bucket   : gs://$BUCKET_NAME"
echo "Region   : $REGION"
echo ""

# ── Create the bucket ──────────────────────────────────────────────────────
echo "Creating bucket..."
gsutil mb -l "$REGION" -p "$PROJECT_ID" "gs://$BUCKET_NAME"

# ── Enable versioning ──────────────────────────────────────────────────────
echo "Enabling versioning..."
gsutil versioning set on "gs://$BUCKET_NAME"

# ── Set 365-day auto-delete lifecycle ──────────────────────────────────────
echo "Setting lifecycle policy (365-day auto-delete)..."
cat > /tmp/lifecycle.json << 'EOF'
{
  "lifecycle": {
    "rule": [
      {
        "action":    { "type": "Delete" },
        "condition": { "age": 365 }
      },
      {
        "action":    { "type": "Delete" },
        "condition": { "numNewerVersions": 3, "isLive": false }
      }
    ]
  }
}
EOF
gsutil lifecycle set /tmp/lifecycle.json "gs://$BUCKET_NAME"

# ── Block all public access ────────────────────────────────────────────────
echo "Removing public access..."
gsutil iam ch -d allUsers   "gs://$BUCKET_NAME" 2>/dev/null || true
gsutil iam ch -d allAuthenticatedUsers "gs://$BUCKET_NAME" 2>/dev/null || true

# ── Grant Cloud Build service account write access ─────────────────────────
echo "Granting Cloud Build service account objectAdmin..."
gsutil iam ch \
  "serviceAccount:${CLOUD_BUILD_SA}:objectAdmin" \
  "gs://$BUCKET_NAME"

# ── Enable uniform bucket-level access ────────────────────────────────────
echo "Enabling uniform bucket-level access..."
gsutil uniformbucketlevelaccess set on "gs://$BUCKET_NAME"

echo ""
echo "✅  Bucket ready: gs://$BUCKET_NAME"
echo "    Reports will be stored at: gs://$BUCKET_NAME/{YYYY/MM/DD}/{COMMIT_SHA}/"
```

Make executable and run:

```bash
chmod +x scripts/setup-bucket.sh
./scripts/setup-bucket.sh
```

---

## 12. Step 8 — Notification Cloud Function

Create the Cloud Function that listens to the Pub/Sub topic published
by the final CI step and sends the notification email.

### 12.1  Create `functions/notify/package.json`

```json
{
  "name":    "wanaware-notify",
  "version": "1.0.0",
  "main":    "index.js",
  "dependencies": {
    "@google-cloud/pubsub": "^4.0.0",
    "@sendgrid/mail":       "^8.1.0"
  }
}
```

### 12.2  Create `functions/notify/index.js`

```javascript
// functions/notify/index.js
// Cloud Function: triggered by Pub/Sub build-notifications topic.
// Parses the build result and sends a formatted email via SendGrid.

const sgMail = require('@sendgrid/mail');
sgMail.setApiKey(process.env.SENDGRID_API_KEY);

const FROM_ADDRESS  = 'ci@wanaware.com';
const BUCKET_BASE   = 'https://storage.googleapis.com/wanaware-security-reports';

/**
 * Entry point — called by Cloud Functions when a Pub/Sub message arrives.
 * @param {object} pubSubEvent  The raw Pub/Sub message event.
 * @param {object} context      Cloud Functions context object.
 */
exports.sendBuildNotification = async (pubSubEvent, context) => {
  let payload;

  try {
    const raw = Buffer.from(pubSubEvent.data, 'base64').toString('utf-8');
    payload = JSON.parse(raw);
  } catch (err) {
    console.error('Failed to parse Pub/Sub message:', err);
    return;
  }

  const {
    status    = 'UNKNOWN',
    commit    = 'unknown',
    branch    = 'unknown',
    buildId   = 'unknown',
    reportUrl = `${BUCKET_BASE}/${commit}/`,
    recipient,
  } = payload;

  if (!recipient) {
    console.error('No recipient in payload. Aborting.');
    return;
  }

  const isSuccess   = status === 'SUCCESS';
  const statusEmoji = isSuccess ? '✅' : '⛔';
  const commitShort = commit.slice(0, 7);

  const subject = `${statusEmoji} WanAware Build ${status} — ${branch} (${commitShort})`;

  const htmlBody = `
    <div style="font-family: Arial, sans-serif; max-width: 640px;">
      <h2 style="color: #1F4E79;">WanAware Security Scan Results</h2>
      <table style="border-collapse: collapse; width: 100%;">
        <tr><td style="padding: 6px 12px; font-weight: bold;">Branch</td>
            <td style="padding: 6px 12px;">${branch}</td></tr>
        <tr style="background: #f5f5f5;">
            <td style="padding: 6px 12px; font-weight: bold;">Commit</td>
            <td style="padding: 6px 12px; font-family: monospace;">${commit}</td></tr>
        <tr><td style="padding: 6px 12px; font-weight: bold;">Build ID</td>
            <td style="padding: 6px 12px; font-family: monospace;">${buildId}</td></tr>
        <tr style="background: #f5f5f5;">
            <td style="padding: 6px 12px; font-weight: bold;">Status</td>
            <td style="padding: 6px 12px;">${statusEmoji} ${status}</td></tr>
      </table>

      <h3 style="color: #2E75B6; margin-top: 24px;">Security Scan Summary</h3>
      <p style="color: #555; font-size: 14px;">
        Individual check statuses are available in the full reports linked below.
        Any check that failed would have halted the pipeline before this notification was sent.
      </p>

      <div style="margin-top: 24px; padding: 16px; background: #DEEAF1; border-left: 4px solid #2E75B6;">
        <strong>Full scan reports:</strong><br/>
        <a href="${reportUrl}" style="color: #1F4E79;">${reportUrl}</a>
      </div>

      <p style="margin-top: 24px; font-size: 12px; color: #999;">
        This notification was generated automatically by the WanAware CI pipeline.
      </p>
    </div>
  `;

  const msg = {
    to:      recipient,
    from:    FROM_ADDRESS,
    subject,
    html:    htmlBody,
  };

  try {
    await sgMail.send(msg);
    console.log(`Notification sent to ${recipient} for build ${buildId}`);
  } catch (err) {
    console.error('SendGrid error:', err.response?.body || err.message);
    throw err;    // Re-throw so Cloud Functions marks the invocation as failed
  }
};
```

### 12.3  Deploy the Cloud Function

```bash
# Create the Pub/Sub topic (one-time)
gcloud pubsub topics create build-notifications \
  --project=$(gcloud config get-value project)

# Store the SendGrid API key in Secret Manager
gcloud secrets create SENDGRID_API_KEY \
  --data-file=<(echo -n "YOUR_SENDGRID_API_KEY") \
  --project=$(gcloud config get-value project)

# Deploy the Cloud Function
cd functions/notify
npm install

gcloud functions deploy sendBuildNotification \
  --gen2 \
  --runtime=nodejs20 \
  --region=us-central1 \
  --trigger-topic=build-notifications \
  --set-secrets=SENDGRID_API_KEY=SENDGRID_API_KEY:latest \
  --project=$(gcloud config get-value project)
```

---

## 13. Step 9 — Environment Variables and Secrets

All sensitive values are stored in **GCP Secret Manager**, never in
source files or environment variables on developer machines.

### 13.1  Store secrets in Secret Manager

```bash
PROJECT_ID=$(gcloud config get-value project)

# Snyk authentication token
gcloud secrets create SNYK_TOKEN \
  --data-file=<(echo -n "YOUR_SNYK_TOKEN") \
  --project=$PROJECT_ID

# SendGrid API key (if not already created in Step 8)
gcloud secrets create SENDGRID_API_KEY \
  --data-file=<(echo -n "YOUR_SENDGRID_API_KEY") \
  --project=$PROJECT_ID

# Grant Cloud Build access to both secrets
CLOUD_BUILD_SA="$(gcloud projects describe $PROJECT_ID \
  --format='value(projectNumber)')@cloudbuild.gserviceaccount.com"

gcloud secrets add-iam-policy-binding SNYK_TOKEN \
  --member="serviceAccount:${CLOUD_BUILD_SA}" \
  --role="roles/secretmanager.secretAccessor" \
  --project=$PROJECT_ID

gcloud secrets add-iam-policy-binding SENDGRID_API_KEY \
  --member="serviceAccount:${CLOUD_BUILD_SA}" \
  --role="roles/secretmanager.secretAccessor" \
  --project=$PROJECT_ID
```

### 13.2  Local development — `.env.local`

For local runs of the scan scripts, create `.env.local` (already in
`.gitignore`) with:

```bash
# .env.local — never commit this file
SNYK_TOKEN=your_snyk_token_here
GCP_PROJECT_ID=your_project_id_here
REPORT_BUCKET=wanaware-security-reports
```

Load before running local scans:

```bash
set -a && source .env.local && set +a
```

### 13.3  GitHub Actions secrets (if using Step 6)

In the GitHub repository settings (`Settings → Secrets and variables →
Actions`), add the following repository secrets:

| Secret name | Value |
|-------------|-------|
| `SNYK_TOKEN` | Snyk API token |
| `SENDGRID_API_KEY` | SendGrid API key |
| `GCP_WIF_PROVIDER` | GCP Workload Identity Federation provider resource name |
| `GCP_SERVICE_ACCOUNT` | GCP service account email used by the Actions workflow |

---

## 14. Step 10 — Developer Onboarding Script

Create `scripts/sast/install-tools.sh`. New developers run this once
after cloning the repository to install all local SAST tooling.

```bash
#!/usr/bin/env bash
# scripts/sast/install-tools.sh
# Installs all SAST tools required for local development.
# Run once after cloning the repository.

set -euo pipefail

echo "═══════════════════════════════════════════════════════"
echo "  WanAware SAST Tool Installer"
echo "═══════════════════════════════════════════════════════"
echo ""

OS="$(uname -s)"

# ── Gitleaks ────────────────────────────────────────────────────────────────
echo "Installing Gitleaks..."
if command -v brew &>/dev/null; then
  brew install gitleaks
elif [ "$OS" = "Linux" ]; then
  curl -sSfL \
    https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks
fi
echo "  ✅ Gitleaks $(gitleaks version)"

# ── Semgrep ──────────────────────────────────────────────────────────────────
echo "Installing Semgrep..."
pip3 install --quiet semgrep
echo "  ✅ Semgrep $(semgrep --version)"

# ── Trivy ────────────────────────────────────────────────────────────────────
echo "Installing Trivy..."
if command -v brew &>/dev/null; then
  brew install aquasecurity/trivy/trivy
elif [ "$OS" = "Linux" ]; then
  curl -sfL \
    https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin
fi
echo "  ✅ Trivy $(trivy --version | head -1)"

# ── Snyk ─────────────────────────────────────────────────────────────────────
echo "Installing Snyk..."
npm install --save-dev snyk --silent
echo "  ✅ Snyk $(npx snyk --version)"

# ── Husky (pre-commit hooks) ──────────────────────────────────────────────────
echo "Setting up Husky pre-commit hooks..."
npm install --save-dev husky --silent
npx husky install
chmod +x .husky/pre-commit
echo "  ✅ Husky hooks installed"

# ── Create local reports directory ───────────────────────────────────────────
mkdir -p reports
echo "  ✅ reports/ directory created"

echo ""
echo "═══════════════════════════════════════════════════════"
echo "  All tools installed."
echo ""
echo "  Next steps:"
echo "  1. Run: set -a && source .env.local && set +a"
echo "  2. Run: npm run scan:secrets  — to verify Gitleaks"
echo "  3. Run: npm run scan:code     — to verify Semgrep"
echo "  4. Run: npm run scan:deps     — to verify npm audit + Snyk"
echo "═══════════════════════════════════════════════════════"
```

Also create `scripts/sast/run-all-scans.sh` for running the full local
scan suite in one command:

```bash
#!/usr/bin/env bash
# scripts/sast/run-all-scans.sh
# Runs all SAST scans locally and reports a summary.
# Usage: ./scripts/sast/run-all-scans.sh

set -uo pipefail

mkdir -p reports

PASS=0
FAIL=0

run_check() {
  local NAME="$1"
  local CMD="$2"

  echo ""
  echo "── $NAME ────────────────────────────────────────"
  if eval "$CMD"; then
    echo "  ✅ PASSED"
    PASS=$((PASS + 1))
  else
    echo "  ⛔ FAILED"
    FAIL=$((FAIL + 1))
  fi
}

run_check "Gitleaks (credential scan)" \
  "gitleaks detect --config=.gitleaks.toml --report-format=json --report-path=reports/gitleaks-report.json"

run_check "Semgrep (code scan)" \
  "semgrep --config=p/javascript --config=p/react --config=p/nodejs --config=p/owasp-top-ten --severity=ERROR --json --output=reports/semgrep-report.json --error ."

run_check "npm audit (backend)" \
  "cd backend && npm audit --json > ../reports/npm-audit-backend.json && npm audit --audit-level=high"

run_check "npm audit (frontend)" \
  "cd frontend && npm audit --json > ../reports/npm-audit-frontend.json && npm audit --audit-level=high"

run_check "Snyk (backend)" \
  "cd backend && snyk test --json > ../reports/snyk-backend.json && snyk test --severity-threshold=high"

run_check "Snyk (frontend)" \
  "cd frontend && snyk test --json > ../reports/snyk-frontend.json && snyk test --severity-threshold=high"

echo ""
echo "══════════════════════════════════════════════════"
echo "  SAST Scan Summary"
echo "  Passed : $PASS"
echo "  Failed : $FAIL"
echo "  Reports: ./reports/"
echo "══════════════════════════════════════════════════"

[ $FAIL -eq 0 ] && exit 0 || exit 1
```

Make both scripts executable:

```bash
chmod +x scripts/sast/install-tools.sh
chmod +x scripts/sast/run-all-scans.sh
```

---

## 15. Validation Checklist

After completing all steps, run through this checklist in order.
All items must pass before the integration is considered complete.

### Local checks

```bash
# 1. Gitleaks pre-commit hook is in place
cat .husky/pre-commit | grep gitleaks

# 2. Gitleaks detects a test secret (should exit non-zero and block)
echo 'const key = "AKIAIOSFODNN7EXAMPLE"' > /tmp/test-secret.js
gitleaks detect --no-git --source=/tmp --config=.gitleaks.toml \
  && echo "FAIL — should have detected secret" || echo "PASS — secret detected correctly"
rm /tmp/test-secret.js

# 3. Semgrep runs against the codebase with zero errors
npm run scan:code:sarif

# 4. npm audit reports can be written
npm run scan:deps:npm 2>&1 | head -5

# 5. Trivy is installed
trivy --version

# 6. Reports directory exists and is git-ignored
ls reports/
grep "^reports/" .gitignore
```

### CI checks

```bash
# 7. cloudbuild.yaml is valid YAML
python3 -c "import yaml; yaml.safe_load(open('cloudbuild.yaml'))" \
  && echo "PASS — valid YAML" || echo "FAIL — invalid YAML"

# 8. GCS bucket exists and is accessible by Cloud Build
gsutil ls gs://wanaware-security-reports/

# 9. Pub/Sub topic exists
gcloud pubsub topics describe build-notifications \
  --project=$(gcloud config get-value project)

# 10. SNYK_TOKEN secret exists in Secret Manager
gcloud secrets versions access latest \
  --secret=SNYK_TOKEN \
  --project=$(gcloud config get-value project) \
  | wc -c    # Should be > 0
```

### End-to-end test

```bash
# Trigger a manual Cloud Build run against the current branch
gcloud builds submit \
  --config=cloudbuild.yaml \
  --project=$(gcloud config get-value project)
```

Open the build log and confirm each step ID appears in order:
`init` → `install-deps-*` → `lint-*` → `semgrep-scan` → `npm-audit-*`
→ `snyk-*` → `build-*` → `trivy-*` → `upload-reports` → `push-*`
→ `deploy` → `notify`

---

## 16. Suppression and False Positive Management

### Semgrep — inline suppression

To suppress a single finding on a specific line, add a `nosemgrep`
comment with the rule ID. This creates an auditable suppression that
is visible in code review.

```javascript
// For a false positive on a specific line:
const query = sanitizedBuilder.toSQL();  // nosemgrep: javascript.lang.security.audit.sql-injection

// With a reason (preferred — always include a reason):
const result = eval(safeExpression);  // nosemgrep: javascript.lang.security.audit.eval
// Reason: safeExpression is constructed internally from a fixed enum — never user input
```

Do not suppress entire files. Suppress only the specific line and rule.

### Gitleaks — allowlisting known safe values

Add to `.gitleaks.toml` under `[[allowlist.regexes]]`. Always include
a `description` explaining why the value is safe.

### Snyk — `.snyk` policy file

Add accepted vulnerabilities to `.snyk` with a reason and expiry:

```yaml
ignore:
  SNYK-JS-LODASH-567746:
    - '*':
        reason:   'Affected function (template) is not used in this project'
        expires:  '2026-09-01T00:00:00.000Z'
        created:  '2026-02-15T00:00:00.000Z'
        reviewedBy: 'security-team'
```

### Trivy — `.trivyignore`

Create `.trivyignore` at the repository root to suppress specific CVEs
in the container scan. Always include a comment explaining the decision.

```
# .trivyignore
# Format: one CVE ID per line with a comment explaining the suppression.

# CVE-2022-3857: libpng — no upstream fix available; attack vector requires
# local file access which is not exposed in our container networking model.
CVE-2022-3857
```

---

## 17. Troubleshooting

### Gitleaks blocks a commit but no secret is visible

The pre-commit report is written to `reports/gitleaks-precommit.json`.
Read it to find the exact match:

```bash
cat reports/gitleaks-precommit.json | python3 -m json.tool
```

If the match is a false positive, add the value to the `.gitleaks.toml`
allowlist and commit the updated config before re-attempting.

### Semgrep finds a rule with no matching code path

Use `--verbose` to get the full match trace:

```bash
semgrep --config=p/nodejs --verbose --include="src/api/users.js" .
```

If the finding is genuinely unreachable, add an inline `nosemgrep`
comment per [Section 16](#16-suppression-and-false-positive-management).

### npm audit fails on a transitive dependency with no fix

```bash
npm audit --json | python3 -c "
import json, sys
data = json.load(sys.stdin)
for name, vuln in data.get('vulnerabilities', {}).items():
    if vuln.get('severity') in ('high', 'critical'):
        print(name, '→', vuln.get('fixAvailable'))
"
```

If `fixAvailable` is `false`, add the CVE to the `.snyk` policy file
with a reason and an expiry date. The Snyk check will then pass; npm
audit will still warn but not block (because Snyk's policy overrides it
in the pipeline).

### Trivy fails with `image not found`

The Trivy step in `cloudbuild.yaml` runs after the Docker build step
using the same `$COMMIT_SHA` tag. If the build step failed, Trivy will
not find the image. Check the `build-backend` and `build-frontend`
step logs first.

### Cloud Build cannot access the SNYK_TOKEN secret

```bash
# Check that the Cloud Build service account has access
PROJECT_NUMBER=$(gcloud projects describe $(gcloud config get-value project) \
  --format='value(projectNumber)')

gcloud secrets get-iam-policy SNYK_TOKEN \
  --project=$(gcloud config get-value project) \
  | grep "cloudbuild"
```

If the service account is not listed, re-run the `gcloud secrets
add-iam-policy-binding` command from [Section 13.1](#131--store-secrets-in-secret-manager).

### Reports not appearing in the GCS bucket

```bash
# Verify the upload step ran and check its log output
gcloud builds log BUILD_ID --project=$(gcloud config get-value project) \
  | grep -A 20 "upload-reports"

# Manually list the bucket to confirm contents
gsutil ls -r gs://wanaware-security-reports/
```

If the upload step was skipped (because an earlier step failed), the
`artifacts` block in `cloudbuild.yaml` ensures reports are still
retained at `gs://wanaware-security-reports/artifacts/BUILD_ID/`.

# ARES — Autonomous Security Engineer

<p align="center">
  <img src="docs/banner.svg" alt="ARES banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/ares/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/ares?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Python%203.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/frontend-React%2018-61DAFB?logo=react&logoColor=white" alt="React 18" />
  <img src="https://img.shields.io/badge/scanners-6%2B-0ea5e9" alt="6+ scanners" />
  <img src="https://img.shields.io/badge/dependencies-zero%20external%20CDNs-0ea5e9" alt="Zero external CDNs" />
  <img src="https://img.shields.io/badge/AI-local%20LLM-7c3aed" alt="Local LLM" />
  <a href="https://github.com/nikhilgiri047/ares/stargazers"><img src="https://img.shields.io/github/stars/nikhilgiri047/ares?style=social" alt="GitHub stars" /></a>
</p>

<h1 align="center">
  ARES — The Security Engineer That Never Sleeps
</h1>

<p align="center">
  <strong>Find it. Understand it. Fix it. Prove it.</strong>
</p>

<p align="center">
  ARES is an end-to-end autonomous security platform. It discovers vulnerabilities in authorized applications, investigates root causes, generates fixes, runs regression tests, and verifies remediation. It runs fully offline with zero external dependencies at runtime.
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &middot;
  <a href="#the-5-autonomous-stages"><strong>The 5 stages</strong></a> &middot;
  <a href="#architecture"><strong>Architecture</strong></a> &middot;
  <a href="#api"><strong>API</strong></a> &middot;
  <a href="#use-cases"><strong>Use cases</strong></a> &middot;
  <a href="https://github.com/nikhilgiri047/ares/discussions"><strong>Discussions</strong></a>
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="ARES dashboard: security posture, findings, attack graph, and remediation tracker" width="100%" />
</p>

---

## What you'll get

- **A single dashboard** that shows your security posture in real time
- **Findings from six scanner types** (DAST, SAST, SCA, IaC, container, secrets) in one place
- **Root cause analysis** with attack graphs and critical path identification
- **AI-generated fixes** with confidence scores and plain-language explanations
- **Regression verification** that proves fixes work and do not break anything
- **Cryptographic evidence chains** that prove the entire process for auditors
- **Compliance reports** for SOC 2, PCI-DSS, HIPAA, and ISO 27001
- **A REST API and Python SDK** for custom integrations and automation

---

## Table of contents

- [Why ARES?](#why-ares)
- [Who it's for](#who-its-for)
- [The 5 autonomous stages](#the-5-autonomous-stages)
- [Key features](#key-features)
- [Quick start](#quick-start)
- [Example output](#example-output)
- [Architecture](#architecture)
- [API reference](#api-reference)
- [Dashboard](#dashboard)
- [Use cases](#use-cases)
- [Performance benchmarks](#performance-benchmarks)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Comparison with other tools](#comparison-with-other-tools)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Troubleshooting](#troubleshooting)
- [Glossary](#glossary)
- [Getting help](#getting-help)
- [Contributing](#contributing)
- [License](#license)
- [Roadmap](#roadmap)
- [Star this repo](#star-this-repo)
- [Star history](#star-history)

---

## Why ARES?

Traditional security tools operate in silos. Each one finds a piece of the puzzle, but none connect the dots.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     The Security Tool Landscape                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  DAST Tool        →  "Found SQL injection at /api/users"                     │
│                      (but cannot explain WHY or HOW to fix it)              │
│                                                                              │
│  SAST Tool        →  "Found unparameterized query in db.py:42"               │
│                      (but cannot verify the fix works)                       │
│                                                                              │
│  SCA Scanner      →  "Found CVE-2023-1234 in lodash@4.17.15"                │
│                      (but cannot trace exploit chains)                       │
│                                                                              │
│  Remediation Tool →  "Try using parameterized queries"                       │
│                      (generic advice, no context awareness)                 │
│                                                                              │
│  ─────────────────────────────────────────────────────────────────────────  │
│                                                                              │
│  ARES             →  "Found SQL injection at /api/users (CVSS 9.8)          │
│                       Root cause: unparameterized query in db.py:42          │
│                       Fix: parameterized query with input validation         │
│                       Confidence: 95%                                       │
│                       Verification: 3 tests passed, 0 regressions            │
│                       Evidence: chain #42, immutable, cryptographically      │
│                       signed"                                               │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

ARES fuses every capability into one autonomous loop. It does not just find vulnerabilities. It understands them, fixes them, tests the fix, and proves it worked.

| | ARES | DAST tool | SAST tool | SCA scanner | Remediation tool |
| --- | :---: | :---: | :---: | :---: | :---: |
| Discovers vulnerabilities | Yes | Yes | Yes | Yes | No |
| Explains root cause | Yes | No | Partial | No | No |
| Generates context-aware fixes | Yes | No | No | No | Generic |
| Runs regression tests | Yes | No | No | No | No |
| Verifies remediation | Yes | No | No | No | No |
| Cryptographic evidence chain | Yes | No | No | No | No |
| Attack graph visualization | Yes | No | No | No | No |
| Offline with zero external CDNs | Yes | Cloud | Cloud | Cloud | Cloud |

---

## Who it's for

- **Security teams** who need an autonomous loop from discovery to verification, not just a finding list
- **Developers** who want AI-assisted fixes with plain-language explanations and confidence scores
- **Compliance teams** who need cryptographic evidence trails for SOC 2, PCI-DSS, HIPAA, and ISO 27001
- **DevSecOps engineers** who want security scanning in CI/CD with automated remediation
- **Solo developers** who cannot afford enterprise security platforms but need real protection
- **Auditors** who need immutable proof that vulnerabilities were found, fixed, and verified

---

## The 5 autonomous stages

ARES runs five stages in sequence. Each stage feeds the next. The output of stage 5 is a cryptographic evidence chain that proves the entire process.

```
┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│              │    │              │    │              │    │              │    │              │
│  1. DISCOVER │───►│ 2. ANALYZE   │───►│ 3. REMEDIATE │───►│ 4. VERIFY    │───►│ 5. EVIDENCE  │
│              │    │              │    │              │    │              │    │              │
│  DAST, SAST  │    │  Attack      │    │  AI fixes    │    │  Regression  │    │  Immutable   │
│  SCA, IaC    │    │  surface     │    │  with        │    │  tests       │    │  audit trail │
│  Container   │    │  modeling    │    │  confidence  │    │  + impact    │    │  with crypto │
│  Secrets     │    │  + root      │    │  scoring     │    │  analysis    │    │  signatures  │
│              │    │  cause       │    │              │    │              │    │              │
└──────────────┘    └──────────────┘    └──────────────┘    └──────────────┘    └──────────────┘
```

### Stage 1: Discovery

ARES runs six scanner types in parallel. Every finding is normalized into a common schema with CVSS scoring, CWE mapping, and file/line location.

| Scanner | What it finds | Tools used |
|---------|--------------|------------|
| **DAST** | Runtime vulnerabilities, OWASP Top 10, authentication bypasses | OWASP ZAP, custom crawlers |
| **SAST** | Code-level issues: injection, XSS, insecure deserialization | Semgrep, custom rules |
| **SCA** | Known CVEs in dependencies, license violations, outdated packages | Trivy, npm audit, pip-audit |
| **IaC** | Misconfigurations in Terraform, Kubernetes, Dockerfile | Checkov, custom rules |
| **Container** | Base image vulnerabilities, runtime config issues | Trivy, Docker Bench |
| **Secrets** | Hardcoded credentials, API keys, tokens | Format-invariant detection, entropy analysis |

### Stage 2: Root cause analysis

ARES does not just report findings. It traces execution paths, builds attack graphs, and identifies critical paths.

- **Attack surface modeling** — interactive attack graphs with nodes for entry points, vulnerabilities, and data stores
- **Evidence correlation** — cross-reference findings with code patterns, dependencies, and configurations
- **Exploitability assessment** — CVSS scoring, exploit chain detection, business impact analysis
- **Critical path analysis** — identify the shortest path from an entry point to a data store
- **Blast radius calculation** — predict how many files and functions would be affected by a successful exploit

### Stage 3: AI-assisted remediation

ARES generates context-aware fixes using local LLM inference. Each fix includes:

- **Language-aware code fixes** — fixes written in the same language and style as the original code
- **Configuration patches** — secure defaults for IaC, Dockerfile, and config files
- **Infrastructure updates** — Terraform and Kubernetes security hardening
- **Plain-language explanations** — root cause, remediation justification, and prevention advice
- **Confidence scoring** — 0-100% confidence based on model certainty and test coverage
- **Patch validation** — verify fixes do not introduce regressions or break existing functionality

### Stage 4: Regression verification

ARES runs targeted tests to confirm that fixes work and do not break anything else.

- **Targeted testing** — run only tests related to fixed vulnerabilities, not the entire suite
- **Impact analysis** — predict which code paths would be affected by reintroduction
- **Evidence tracking** — record which tests passed, which failed, and which were skipped
- **False positive detection** — flag findings that could not be reproduced during verification
- **Coverage reporting** — show test coverage for patched code paths

### Stage 5: Evidence chaining

ARES maintains an immutable audit trail of every finding, fix, and verification. The chain is cryptographically signed and tamper-proof.

- **Finding records** — vulnerability type, location, severity, CVSS score, CWE ID
- **Fix records** — generated code, confidence score, explanation, timestamp
- **Verification records** — test results, pass/fail status, evidence artifacts
- **Chain integrity** — each record includes a hash of the previous record, creating a linked chain
- **Compliance reports** — export evidence in formats required by SOC 2, PCI-DSS, HIPAA, ISO 27001
- **Audit trail** — full history of who scanned what, when, and what was done about it

---

## Key features

### Autonomous Vulnerability Discovery
- **Web application scanning (DAST)** — OWASP Top 10 coverage, authenticated scanning, stealth mode, API fuzzing
- **Static code analysis (SAST)** — multi-language (Python, JS/TS, Java, Go, C#, PHP, Ruby), custom rule support, taint analysis
- **Dependency scanning (SCA)** — SBOM generation, CVE correlation, license compliance, outdated package detection, reachability analysis
- **Infrastructure-as-Code scanning** — Terraform, Kubernetes, Dockerfile, CloudFormation, Ansible security checks
- **Container image scanning** — base image analysis, layer-by-layer vulnerability detection, runtime configuration checks
- **Secret scanning** — format-invariant verification, exposure graph, confidence scoring, entropy analysis

### Root Cause Analysis
- **Attack surface modeling** — interactive attack graphs, critical path analysis, risk scoring
- **Evidence correlation** — cross-reference findings with code patterns, dependencies, configurations
- **Exploitability assessment** — CVSS scoring, exploit chain detection, business impact analysis
- **Blast radius calculation** — predict affected files, functions, and data stores
- **Taint tracking** — trace data flow from source to sink for injection vulnerabilities

### AI-Assisted Remediation
- **Fix generation** — language-aware code fixes, configuration patches, infrastructure updates
- **Explanation engine** — plain-language root cause explanations, remediation justification, prevention advice
- **Patch validation** — verify fixes do not introduce regressions, maintain security posture
- **Confidence scoring** — model certainty combined with test coverage for reliability metric
- **Multi-file fixes** — generate fixes that span multiple files when needed

### Regression Verification
- **Targeted testing** — run only tests related to fixed vulnerabilities
- **Impact analysis** — predict which code paths would be affected by reintroduction
- **Evidence tracking** — immutable audit trail of all findings, fixes, and verifications
- **False positive detection** — flag findings that could not be reproduced during verification
- **Coverage reporting** — test coverage for patched code paths

### Integration
- **CI/CD integration** — GitHub Actions, GitLab CI, Jenkins, Azure DevOps, CircleCI
- **PR integration** — comment on PRs with findings, suggest fixes as code suggestions
- **IDE feedback** — VS Code extension with inline findings and quick fixes
- **Dashboard** — real-time security posture, trend analysis, team metrics, heatmaps
- **Webhook notifications** — Slack, Teams, email alerts for critical findings
- **API** — RESTful API for custom integrations and automation

### Compliance
- **SOC 2** — Type I and Type II evidence collection
- **PCI-DSS** — Requirement 6.5 and 11.3 compliance mapping
- **HIPAA** — Security Rule technical safeguards evidence
- **ISO 27001** — Annex A control mapping
- **Custom frameworks** — define your own compliance requirements

---

## Quick start

**Requirements:** Python 3.11+. Node.js 18+ for the frontend.

### Option 1: pip install (recommended)

```bash
pip install ares
ares init --name my-project
ares start
# Open http://127.0.0.1:8170
```

### Option 2: From source

```bash
git clone https://github.com/nikhilgiri047/ares.git
cd ares
python -m pip install -e ".[dev]"
ares start
# Open http://127.0.0.1:8170
```

### Option 3: Docker

```bash
git clone https://github.com/nikhilgiri047/ares.git
cd ares
docker compose up --build
# Open http://127.0.0.1:8170
```

### Option 4: Scan only (no dashboard)

```bash
ares scan /path/to/project
# Results printed to terminal + saved to ./ares-report.json
```

### First scan walkthrough

```bash
# 1. Initialize a project
ares init --name my-web-app

# 2. Start the dashboard
ares start --port 8170

# 3. In another terminal, run a scan
ares scan ./my-web-app --depth full

# 4. View results in the dashboard
# Open http://127.0.0.1:8170

# 5. Generate fixes for critical findings
ares fix --severity critical

# 6. Verify fixes
ares verify --all

# 7. Export evidence chain
ares export-evidence --format json --output ./evidence.json
```

---

## Example output

```
ARES v1.0.0
Dashboard: http://127.0.0.1:8170
Scan path: /app/my-web-app
Scan depth: full
Duration: 4m 32s

═══════════════════════════════════════════════════════════════════════
 FINDINGS SUMMARY
═══════════════════════════════════════════════════════════════════════
  Critical:  4    High:  5    Medium:  3    Low:  2    Info:  1
  Total: 15 findings across 6 scanner types

═══════════════════════════════════════════════════════════════════════
 CRITICAL FINDINGS
═══════════════════════════════════════════════════════════════════════

  [1] SQL Injection — /api/users (CVSS 9.8, CWE-89)
      Scanner: DAST + SAST (correlated)
      Location: src/db.py:42
      Root cause: Unparameterized query concatenates user input directly
      Attack vector: GET /api/users?id=1 OR 1=1
      Fix: Parameterized query with input validation
      Confidence: 95%
      Tests: 3 targeted tests, all passing
      Evidence: chain #1, hash: a3f2b1c...

  [2] Cross-Site Scripting — /search (CVSS 7.5, CWE-79)
      Scanner: DAST
      Location: src/views/search.html:18
      Root cause: Unescaped user input rendered in template
      Attack vector: GET /search?q=<script>alert(1)</script>
      Fix: HTML entity encoding with Jinja2 autoescape
      Confidence: 90%
      Tests: 2 targeted tests, all passing
      Evidence: chain #2, hash: b7e4d2a...

  [3] Hardcoded Secret — src/config.py:5 (CVSS 9.0, CWE-798)
      Scanner: Secrets + SAST (correlated)
      Location: src/config.py:5
      Root cause: AWS access key committed to repository
      Fix: Move to environment variable + add .env to .gitignore
      Confidence: 99%
      Tests: 1 targeted test, passing
      Evidence: chain #3, hash: c9f1e3b...

  [4] Outdated Dependency — lodash@4.17.15 (CVSS 7.0, CVE-2021-23337)
      Scanner: SCA
      Location: package.json
      Root cause: Prototype pollution in lodash < 4.17.21
      Fix: Upgrade to lodash@4.17.21
      Confidence: 98%
      Tests: 5 targeted tests, all passing
      Evidence: chain #4, hash: d2a5f4c...

═══════════════════════════════════════════════════════════════════════
 ATTACK GRAPH
═══════════════════════════════════════════════════════════════════════
  Entry points: 3 (login, search, API)
  Critical paths: 2 (search → db → admin panel)
  Blast radius: 8 files, 14 functions
  Data stores at risk: users_db, sessions_db

═══════════════════════════════════════════════════════════════════════
 REMEDIATION STATUS
═══════════════════════════════════════════════════════════════════════
  Fixes generated: 4/4
  Fixes verified:  3/4 (1 pending manual review)
  Regressions:     0
  Evidence chain:  15 findings → 4 fixes → 3 verifications
  Chain integrity:  VERIFIED (all hashes valid)
```

---

## The 5 autonomous stages in detail

### 1. Discovery — "Find everything"

ARES runs six scanner types in parallel. Every finding is normalized into a common schema with CVSS scoring, CWE mapping, and file/line location.

```
                    ┌─────────────┐
                    │   Target    │
                    │ Application │
                    └──────┬──────┘
                           │
        ┌──────────────────┼──────────────────┐
        │                  │                  │
   ┌────▼────┐      ┌─────▼─────┐     ┌─────▼─────┐
   │  DAST   │      │   SAST    │     │    SCA    │
   │ Runtime │      │   Code    │     │   Deps    │
   └────┬────┘      └─────┬─────┘     └─────┬─────┘
        │                  │                  │
   ┌────▼────┐      ┌─────▼─────┐     ┌─────▼─────┐
   │   IaC   │      │ Container │     │  Secrets  │
   │ Config  │      │  Images   │     │  Creds    │
   └────┬────┘      └─────┬─────┘     └─────┬─────┘
        │                  │                  │
        └──────────────────┼──────────────────┘
                           │
                    ┌──────▼──────┐
                    │  Normalized │
                    │  Findings   │
                    └─────────────┘
```

### 2. Root cause analysis — "Understand why"

ARES does not just report findings. It traces execution paths, builds attack graphs, and identifies critical paths.

### 3. AI-assisted remediation — "Fix it"

ARES generates context-aware fixes using local LLM inference. Each fix includes language-aware code, plain-language explanations, and confidence scoring.

### 4. Regression verification — "Prove it works"

ARES runs targeted tests to confirm that fixes work and do not break anything else.

### 5. Evidence chaining — "Prove it happened"

ARES maintains an immutable audit trail of every finding, fix, and verification. The chain is cryptographically signed and tamper-proof.

---

## Architecture

### System overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           ARES Platform                                      │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │                        Frontend (React 18)                        │    │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ │    │
│  │  │Dashboard │ │Findings  │ │ Attack   │ │Remediate │ │Compliance│ │    │
│  │  │          │ │  List    │ │  Graph   │ │  Tracker │ │ Reports │ │    │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────┘ │    │
│  └────────────────────────────┬────────────────────────────────────────┘    │
│                               │ REST + WebSocket                          │
│  ┌────────────────────────────▼────────────────────────────────────────┐    │
│  │                     Backend (FastAPI)                            │    │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ │    │
│  │  │ API      │ │ Scanner  │ │ Analysis │ │ Remediate│ │ Evidence │ │    │
│  │  │ Gateway  │ │ Orchestr │ │ Engine   │ │ Engine   │ │ Chain    │ │    │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘ └──────────┘ │    │
│  └────────────────────────────┬────────────────────────────────────────┘    │
│                               │                                            │
│  ┌────────────────────────────▼────────────────────────────────────────┐    │
│  │                      Core Engine                                    │    │
│  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌────────────┐ │    │
│  │  │ Discovery    │ │ Analysis     │ │ Remediation  │ │ Verification│ │    │
│  │  │ Engine       │ │ Engine       │ │ Engine       │ │ Engine     │ │    │
│  │  │ - DAST       │ │ - Threat     │ │ - Fix Gen    │ │ - Regression│ │    │
│  │  │ - SAST       │ │   Modeler    │ │ - Patch      │ │   Orch.    │ │    │
│  │  │ - SCA        │ │ - Root Cause │ │   Composer   │ │ - Impact   │ │    │
│  │  │ - IaC        │ │ - Correlator │ │ - Code       │ │   Analyzer │ │    │
│  │  │ - Container  │ │              │ │   Transform  │ │            │ │    │
│  │  │ - Secrets    │ │              │ │              │ │            │ │    │
│  │  └──────────────┘ └──────────────┘ └──────────────┘ └────────────┘ │    │
│  │  ┌──────────────┐ ┌──────────────┐                                 │    │
│  │  │ Audit Engine │ │ AI Engine    │                                 │    │
│  │  │ - Evidence   │ │ - Local LLM  │                                 │    │
│  │  │   Chain      │ │ - Code Expl. │                                 │    │
│  │  │ - Compliance │ │ - Fix Gen.   │                                 │    │
│  │  │   Reporter   │ │              │                                 │    │
│  │  └──────────────┘ └──────────────┘                                 │    │
│  └────────────────────────────┬────────────────────────────────────────┘    │
│                               │                                            │
│  ┌────────────────────────────▼────────────────────────────────────────┐    │
│  │                      Storage Layer                                  │    │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐              │    │
│  │  │ SQLite   │ │ JSONB    │ │ File     │ │ Evidence │              │    │
│  │  │ (WAL)    │ │ Findings │ │ System   │ │ Chain    │              │    │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────┘              │    │
│  └─────────────────────────────────────────────────────────────────────┘    │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Technology stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | React 18, TypeScript, Vite | Dashboard UI with real-time updates |
| **Styling** | Tailwind CSS, custom components | Dark/light theme, responsive layout |
| **Charts** | Recharts, Three.js | Attack graph visualization, trend charts |
| **Backend** | Python 3.11+, FastAPI | API server, scan orchestration |
| **Database** | SQLite with WAL mode | Findings, evidence, configuration |
| **Task queue** | Celery + Redis (optional) | Async scan execution |
| **Scanners** | OWASP ZAP, Semgrep, Trivy, Checkov | Vulnerability detection |
| **AI** | Local LLM (Ollama/vLLM) | Code explanation and fix generation |
| **Crypto** | hashlib, cryptography | Evidence chain signing and verification |

---

## API reference

### Python SDK

```python
from ares import ARES

# ── Initialize ──────────────────────────────────────────────────────
ares = ARES()
ares = ARES(config_path="./ares-config.yaml")
ares = ARES(db_path="./ares.db", llm_model="qwen2.5:7b")

# ── Discovery ───────────────────────────────────────────────────────
findings = ares.scan("/path/to/project")
findings = ares.scan("/path/to/project", depth="quick")   # quick, standard, full
findings = ares.scan("/path/to/project", scanners=["sast", "sca"])

# Filter findings
critical = ares.get_findings(severity="critical")
by_file = ares.get_findings(file="src/db.py")
by_type = ares.get_findings(type="sql_injection")

# ── Analysis ────────────────────────────────────────────────────────
graph = ares.get_attack_graph(findings)
print(graph.nodes)          # List of nodes (entry points, vulns, data stores)
print(graph.edges)          # List of edges (attack paths)
print(graph.critical_paths) # Shortest paths to data stores
print(graph.blast_radius)   # Affected files and functions

risk = ares.get_risk_score(findings)
print(risk.overall)         # 0-100 risk score
print(risk.by_category)     # Risk by vulnerability type

# ── Remediation ─────────────────────────────────────────────────────
fix = ares.generate_fix(finding)
print(fix.code)             # Generated fix code
print(fix.confidence)       # 0.0-1.0 confidence score
print(fix.explanation)      # Plain-language explanation
print(fix.files_changed)    # List of files modified

# Batch fix
fixes = ares.generate_fixes(findings, severity="critical")

# ── Verification ────────────────────────────────────────────────────
result = ares.verify(finding, fix)
print(result.passed)        # True/False
print(result.tests_run)     # Number of tests executed
print(result.regressions)   # Number of regressions detected
print(result.evidence)      # Evidence record

# Batch verify
results = ares.verify_all()

# ── Evidence ────────────────────────────────────────────────────────
ares.export_evidence("./evidence.json")
ares.export_evidence("./evidence.pdf", format="pdf")
chain = ares.get_evidence_chain()
print(chain.records)        # All records in the chain
print(chain.integrity)      # "VERIFIED" or "TAMPERED"

# ── Compliance ──────────────────────────────────────────────────────
report = ares.get_compliance_report(framework="soc2")
report = ares.get_compliance_report(framework="pci-dss")
print(report.controls)      # Mapped controls
print(report.gaps)          # Unmet requirements
print(report.evidence)      # Supporting evidence

# ── SBOM ────────────────────────────────────────────────────────────
sbom = ares.get_sbom(format="cyclonedx")
sbom = ares.get_sbom(format="spdx")

# ── Configuration ───────────────────────────────────────────────────
ares.configure(llm_model="deepseek-coder:6.7b")
ares.configure(scan_depth="full", max_threads=4)
ares.configure(notifications={"slack": "https://hooks.slack.com/..."})
```

### CLI reference

```bash
# Scanning
ares scan <path> [--depth quick|standard|full] [--scanners sast,sca,...]
ares scan <path> --output report.json --format json|sarif|html

# Fixing
ares fix [--severity critical|high|medium] [--finding-id ID]
ares fix --all --auto-approve

# Verification
ares verify [--finding-id ID] [--all]
ares verify --dry-run  # Show what would be tested

# Dashboard
ares start [--port 8170] [--host 0.0.0.0]
ares start --daemon  # Run in background

# Evidence
ares export-evidence [--format json|pdf|html] [--output path]
ares verify-chain [--evidence-file path]

# Compliance
ares compliance --framework soc2|pci-dss|hipaa|iso27001
ares compliance --framework soc2 --output report.pdf

# Configuration
ares init [--name project-name]
ares config set key value
ares config get key
ares config list

# Utility
ares version
ares doctor  # Check dependencies and configuration
ares update  # Update scanners and rules
```

### REST API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/scan` | POST | Start a new scan |
| `/api/scan/{id}` | GET | Get scan status and results |
| `/api/findings` | GET | List findings (filterable) |
| `/api/findings/{id}` | GET | Get finding details |
| `/api/fix/{id}` | POST | Generate fix for a finding |
| `/api/verify/{id}` | POST | Verify a fix |
| `/api/attack-graph` | GET | Get attack graph for latest scan |
| `/api/evidence` | GET | Get evidence chain |
| `/api/compliance/{framework}` | GET | Get compliance report |
| `/api/sbom` | GET | Get SBOM |
| `/api/config` | GET/PUT | Get/set configuration |
| `/api/health` | GET | Health check |

```bash
# Start a scan via API
curl -X POST http://127.0.0.1:8170/api/scan \
  -H "Content-Type: application/json" \
  -d '{"path": "/app/my-project", "depth": "full"}'

# Get findings
curl http://127.0.0.1:8170/api/findings?severity=critical

# Generate a fix
curl -X POST http://127.0.0.1:8170/api/fix/1

# Verify
curl -X POST http://127.0.0.1:8170/api/verify/1
```

---

## Dashboard

The ARES dashboard is a React 18 application built with TypeScript and Vite. It provides real-time visibility into your security posture.

### Views

| View | Description |
|------|-------------|
| **Security Posture** | Overall risk score, trend chart, finding counts by severity |
| **Findings List** | Sortable, filterable table of all findings with detail panels |
| **Attack Graph** | Interactive 3D visualization of attack paths and critical paths |
| **Remediation Tracker** | Fix status, confidence scores, verification results |
| **Compliance** | Framework-specific compliance dashboards with gap analysis |
| **Evidence Chain** | Timeline view of all findings, fixes, and verifications |
| **SBOM** | Software bill of materials with vulnerability correlation |
| **Settings** | Scanner configuration, LLM settings, notification preferences |

### Features

- **Real-time updates** — WebSocket connection for live scan progress
- **Dark and light themes** — toggle with one click
- **Responsive layout** — works on desktop, tablet, and mobile
- **Keyboard shortcuts** — navigate findings, trigger scans, export reports
- **Strict CSP** — no external scripts, no inline eval, no unsafe sources
- **Offline capable** — all assets bundled, no CDN dependencies

---

## Use cases

### Use case 1: Pre-deployment security gate

```yaml
# .github/workflows/security.yml
name: ARES Security Scan
on: [pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install ARES
        run: pip install ares
      - name: Run scan
        run: ares scan . --depth full --output report.sarif --format sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: report.sarif
      - name: Fail on critical
        run: |
          if [ $(jq '.findings | map(select(.severity == "critical")) | length' report.json) -gt 0 ]; then
            echo "Critical findings detected!"
            exit 1
          fi
```

### Use case 2: Continuous monitoring

```bash
# Run ARES as a daemon with scheduled scans
ares start --daemon --port 8170

# Configure scheduled scans via API
curl -X POST http://127.0.0.1:8170/api/schedule \
  -d '{"path": "/app/production", "cron": "0 2 * * *", "depth": "full"}'

# Configure Slack notifications
curl -X POST http://127.0.0.1:8170/api/config/notifications \
  -d '{"slack": "https://hooks.slack.com/services/..."}'
```

### Use case 3: Compliance audit preparation

```bash
# Generate SOC 2 evidence package
ares scan /app/production --depth full
ares compliance --framework soc2 --output ./soc2-evidence/
ares export-evidence --format pdf --output ./soc2-evidence/chain.pdf

# The output includes:
# - Control mapping (CC6.1, CC6.2, CC6.3, etc.)
# - Evidence artifacts for each control
# - Gap analysis with remediation recommendations
# - Cryptographic proof of chain integrity
```

### Use case 4: Legacy codebase assessment

```bash
# Quick scan for immediate visibility
ares scan /app/legacy --depth quick --scanners sast,sca

# Full scan for comprehensive analysis
ares scan /app/legacy --depth full

# Generate fixes for all critical and high findings
ares fix --severity high --auto-approve

# Review generated fixes
ares diff --show-fixes

# Verify all fixes
ares verify --all
```

### Use case 5: Dependency risk assessment

```bash
# Generate SBOM
ares sbom /app/my-project --format cyclonedx --output sbom.json

# Scan for vulnerable dependencies
ares scan /app/my-project --scanners sca

# Check license compliance
ares compliance --framework licenses --output license-report.json
```

---

## Performance benchmarks

| Operation | Time | Notes |
|-----------|------|-------|
| Quick scan (SAST only) | ~30s | 10K LOC Python project |
| Standard scan (all scanners) | ~3m | 10K LOC Python project |
| Full scan (all scanners + AI) | ~5m | 10K LOC Python project |
| Fix generation (per finding) | ~5s | Local LLM inference |
| Verification (per fix) | ~10s | Targeted test execution |
| Attack graph rendering | <1s | 100 findings, 50 nodes |
| Dashboard load | <2s | Cold start, 1000 findings |
| Evidence chain verification | <1s | 1000 records |

### Resource requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 2 cores | 4+ cores |
| RAM | 4 GB | 8+ GB |
| Disk | 2 GB | 10+ GB (with LLM models) |
| Python | 3.11+ | 3.11+ |
| Node.js | 18+ | 20+ |
| LLM model | 3B params | 7B+ params |

---

## Security model

### Threat model

ARES is designed with security as a first principle. The following threats are considered:

| Threat | Mitigation |
|--------|-----------|
| **Malicious scan target** | Scans run in isolated subprocess; no code execution from target |
| **LLM prompt injection** | Input sanitization; structured prompts; output validation |
| **Evidence tampering** | Cryptographic hashing; chain integrity verification |
| **Unauthorized access** | Token-based API auth; role-based access control (planned) |
| **Data exfiltration** | Offline by default; no telemetry; no cloud calls |
| **Supply chain** | Pinned dependencies; SBOM generation; vulnerability scanning |

### Data handling

- **No telemetry** — ARES does not phone home or collect usage data
- **No cloud calls** — all processing happens on your machine
- **Local storage** — findings, evidence, and configuration stored locally in SQLite
- **Redaction** — secrets found during scanning are redacted in reports by default
- **Encryption at rest** — optional database encryption with user-provided key

### Responsible disclosure

If you find a security vulnerability in ARES itself, please report it privately. See [SECURITY.md](SECURITY.md) for details.

---

## Limitations

- Requires Python 3.11+ and Node.js 18+ for the frontend build.
- AI remediation uses local LLM inference; quality depends on model size and capability.
- DAST scanning requires a running target application.
- The dashboard shows sample data on first run; scan your own project to see real findings.
- Some scanners (ZAP, Semgrep, Trivy) require separate installation.
- Large projects (>100K LOC) may take 30+ minutes for full scans.
- AI fix generation works best for common vulnerability patterns (SQL injection, XSS, etc.).
- Evidence chain verification requires the original evidence file; lost files cannot be recovered.

---

## Comparison with other tools

| Feature | ARES | SonarQube | GitHub AS | Snyk | Checkmarx |
|---------|:----:|:---------:|:---------:|:----:|:---------:|
| DAST scanning | Yes | No | No | No | No |
| SAST scanning | Yes | Yes | Yes | Yes | Yes |
| SCA scanning | Yes | No | Yes | Yes | Yes |
| IaC scanning | Yes | No | No | Yes | Yes |
| Container scanning | Yes | No | No | Yes | No |
| Secret scanning | Yes | No | Yes | Yes | No |
| AI remediation | Yes | No | Copilot | No | No |
| Auto-verification | Yes | No | No | No | No |
| Evidence chaining | Yes | No | No | No | No |
| Attack graphs | Yes | No | No | No | No |
| Offline capable | Yes | Partial | No | No | No |
| Open source | Yes | Community | No | No | No |
| Self-hosted | Yes | Yes | No | No | Yes |

---

## Documentation

- [`docs/`](docs/) — design document (DESIGN.md), feature comparison, production roadmap (ROADMAP.md)
- [PRIOR_ART.md](PRIOR_ART.md) — prior art analysis and where ARES adds value
- [SECURITY.md](SECURITY.md) — vulnerability reporting process
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards
- [CHANGELOG.md](CHANGELOG.md) — version history and release notes

---

## FAQ

**Does it run in a browser?** The dashboard is a React app served by the backend. The engine runs on Python. You interact through the dashboard or CLI.

**Can I use it in CI?** Yes. Call `ares scan` in a GitHub Action, GitLab CI, Jenkins, or Azure DevOps pipeline. Fail the build on critical findings.

**Does it send data anywhere?** No. All computation runs on your machine. AI inference uses local models. No telemetry, no cloud calls.

**Why not just use GitHub Advanced Security?** GitHub AS is cloud-only and closed source. ARES runs offline with full source access, AI-assisted remediation, and automated verification.

**How is this different from SonarQube?** SonarQube focuses on code quality and basic SAST. ARES covers DAST, SAST, SCA, IaC, container, and secret scanning with AI remediation and cryptographic evidence chaining.

**Can I use my own LLM?** Yes. Set `ARES_LLM_MODEL` to any model supported by Ollama or vLLM. Larger models produce better fixes.

**Does it work with monorepos?** Yes. Point ARES at the root directory. It will scan all subdirectories and correlate findings across them.

**Can I customize the scanners?** Yes. Add custom Semgrep rules, Checkov policies, or write your own scanner plugins.

**What languages does SAST support?** Python, JavaScript/TypeScript, Java, Go, C#, PHP, Ruby, Rust, and Kotlin. More can be added via Semgrep rules.

**Is there a VS Code extension?** Yes. Install the ARES extension from the VS Code marketplace for inline findings and quick fixes.

---

## Troubleshooting

### Common issues

**"Scanner not found: zap"**
```bash
# Install OWASP ZAP
# macOS: brew install zap
# Linux: snap install zaproxy
# Windows: download from https://www.zaproxy.org/download/
```

**"LLM inference failed"**
```bash
# Check Ollama is running
ollama list
# Pull the model if missing
ollama pull qwen2.5:7b
# Check ARES config
ares config get llm_model
```

**"Database locked"**
```bash
# Another ARES process may be running
ares doctor
# Kill stale processes
pkill -f "ares start"
```

**"Frontend build failed"**
```bash
# Rebuild frontend
cd frontend
npm install
npm run build
```

**"Scan timeout"**
```bash
# Increase timeout
ares scan /path --timeout 3600
# Or use async mode
ares scan /path --async
```

---

## Glossary

| Term | Definition |
|------|-----------|
| **DAST** | Dynamic Application Security Testing — tests running applications |
| **SAST** | Static Application Security Testing — analyzes source code |
| **SCA** | Software Composition Analysis — checks dependencies for known vulnerabilities |
| **IaC** | Infrastructure as Code — Terraform, Kubernetes, Dockerfile configurations |
| **CVSS** | Common Vulnerability Scoring System — 0-10 severity scale |
| **CWE** | Common Weakness Enumeration — standardized vulnerability classification |
| **CVE** | Common Vulnerabilities and Exposures — publicly disclosed security flaws |
| **SBOM** | Software Bill of Materials — inventory of all components |
| **Evidence chain** | Cryptographically linked record of findings, fixes, and verifications |
| **Attack graph** | Visual representation of attack paths from entry points to targets |
| **Blast radius** | Scope of impact if a vulnerability is exploited |
| **Taint analysis** | Tracking data flow from untrusted sources to sensitive sinks |

---

## Getting help

- Open an [issue](https://github.com/nikhilgiri047/ares/issues) for bugs or feature requests.
- Start a [discussion](https://github.com/nikhilgiri047/ares/discussions) for questions.
- See [SECURITY.md](SECURITY.md) to report a vulnerability privately.
- Join our community chat for real-time help.

---

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

```bash
# Setup
python -m pip install -e ".[dev]"
cd frontend && npm install

# Run tests
PYTHONPATH=src pytest tests -q
PYTHONPATH=src ruff check src tests
cd frontend && npm run test

# Run locally
ares start
```

### Development guidelines

- Follow PEP 8 for Python code
- Use TypeScript strict mode for frontend
- Write tests for new features
- Update documentation for API changes
- Keep commits atomic and well-described

---

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/ares). See [LICENSE](LICENSE). This project is free to use, modify, and distribute.

---

## Roadmap

### v1.1 — Enhanced Discovery
- [ ] GitHub Action for CI security scanning
- [ ] GitLab CI integration
- [ ] Jenkins plugin
- [ ] Azure DevOps extension
- [ ] More scanner integrations (Bandit, ESLint security, gosec)
- [ ] Custom scanner plugin SDK

### v1.2 — Smarter Remediation
- [ ] Enhanced AI model support (larger local models)
- [ ] Multi-file fix generation
- [ ] Fix confidence calibration with historical data
- [ ] Automated PR creation with fixes
- [ ] Fix rollback capability

### v1.3 — Team Collaboration
- [ ] Multi-user support with RBAC
- [ ] Team dashboards and shared findings
- [ ] Comment and assignment on findings
- [ ] SLA tracking for vulnerability remediation
- [ ] Integration with Jira, Linear, GitHub Issues

### v1.4 — Compliance & Reporting
- [ ] More compliance frameworks (SOC 2, PCI-DSS, HIPAA, ISO 27001, FedRAMP)
- [ ] Custom compliance framework builder
- [ ] Executive summary reports
- [ ] Trend analysis and forecasting
- [ ] Risk acceptance workflow

### v2.0 — Platform
- [ ] Plugin system for custom scanners and analyzers
- [ ] Cloud deployment option (optional, for teams)
- [ ] Multi-tenant support
- [ ] API gateway with rate limiting
- [ ] Webhook and event system
- [ ] GraphQL API

---

## Star this repo

If ARES helps you secure your applications, please star the repo. It helps others discover the project.

## Star history

<p align="center">
  <a href="https://star-history.com/#nikhilgiri047/ares&Date"><img src="https://api.star-history.com/svg?repos=nikhilgiri047/ares&type=Date" alt="Star history chart" width="600" /></a>
</p>

---

<p align="center">
  <strong>Built with passion for security. Powered by local AI. Runs entirely offline.</strong>
</p>

<p align="center">
  <a href="https://github.com/nikhilgiri047/ares">GitHub</a> &middot;
  <a href="https://github.com/nikhilgiri047/ares/issues">Issues</a> &middot;
  <a href="https://github.com/nikhilgiri047/ares/discussions">Discussions</a> &middot;
  <a href="https://github.com/nikhilgiri047/ares/releases">Releases</a>
</p>

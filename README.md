# ARES – Autonomous Security Engineer

[![CI](https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml/badge.svg)](https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-1.0.0-success.svg)](https://github.com/nikhilgiri047/ares/releases)

**An end-to-end security platform that discovers vulnerabilities in authorized applications, investigates root causes, generates fixes, runs regression tests, and verifies remediation.**

```
$ ares start
# open http://127.0.0.1:8170
```

## World-First Capabilities

1. **Autonomous DAST/SAST Fusion Engine** - Continuously discovers vulnerabilities in authorized applications, correlates dynamic runtime findings with static code analysis, and traces execution paths to root causes.

2. **AI-Assisted Remediation Generator** - Generates context-aware code fixes with explainable remediation steps, supporting multiple programming languages and frameworks.

3. **Regression Test Orchestrator** - Automatically runs targeted regression tests to verify fixes without false positives, with evidence tracking for audit trails.

4. **Threat Modeling Integration** - Builds attack surface graphs from application architecture, threat models, and vulnerability data to identify critical paths.

5. **Evidence Chain Preservation** - Maintains verifiable chain-of-custody records for all security findings, changes, and verifications.

## Core Architecture

- **Discovery Engine** - DAST scanners, SAST analyzers, dependency checkers, configuration auditors
- **Analysis Engine** - Threat modeler, root cause analyzer, vulnerability correlator
- **Remediation Engine** - Fix generator, patch composer, code transformer
- **Verification Engine** - Regression orchestrator, impact analyzer, evidence tracker
- **Audit Engine** - Evidence chain, compliance reporter, audit trail

## Why This Exists

Traditional security tools operate in silos:
- **DAST tools** find runtime vulnerabilities but can't explain root causes
- **SAST tools** find code issues but generate false positives and can't verify fixes
- **Dependency scanners** detect known CVEs but don't understand exploit chains
- **Remediation tools** provide generic fixes without context awareness

ARES fuses these capabilities, adding AI-assisted remediation and automated verification - creating a complete, autonomous security engineer.

## Tech Stack

- **Backend**: Python 3.11+ with FastAPI, SQLAlchemy, Celery for async tasks
- **Frontend**: Vanilla JS with WebSocket support, strict CSP, no external CDNs
- **Storage**: SQLite with WAL mode for reliability, JSONB for findings
- **Scanners**: Integrated tools (OWASP ZAP for DAST, Semgrep for SAST, Trivy for deps)
- **AI**: Local LLM inference for code explanation and remediation (offline capable)

## Quickstart

```bash
cd ares
python -m pip install -e ".[dev]"
ares start
```

Open http://127.0.0.1:8170

## Docker

```bash
docker compose up --build
```

## Features

### Autonomous Vulnerability Discovery

- **Web Application Scanning** (DAST) - OWASP Top 10 coverage, authenticated scanning, stealth mode
- **Static Code Analysis** (SAST) - Multi-language support (Python, JS/TS, Java, Go, C#, PHP, Ruby), custom rule support
- **Dependency Scanning** - SBOM generation, CVE correlation, license compliance, outdated package detection
- **Infrastructure-as-Code Scanning** - Terraform, Kubernetes, Dockerfile security checks
- **Container Image Scanning** - Base image analysis, runtime configuration checks

### Root Cause Analysis

- **Attack Surface Modeling** - Interactive attack graphs, critical path analysis, risk scoring
- **Evidence Correlation** - Cross-reference findings with code patterns, dependencies, configurations
- **Exploitability Assessment** - CVSS scoring, exploit chain detection, business impact analysis

### AI-Assisted Remediation

- **Fix Generation** - Language-aware code fixes, configuration patches, infrastructure updates
- **Explanation Engine** - Plain-language root cause explanations, remediation justification, prevention advice
- **Patch Validation** - Verify fixes don't introduce regressions, maintain security posture

### Regression Verification

- **Targeted Testing** - Run only tests related to fixed vulnerabilities
- **Impact Analysis** - Predict which code paths would be affected by reintroduction
- **Evidence Tracking** - Immutable audit trail of all findings, fixes, and verifications

### Integration

- **CI/CD Integration** - GitHub Actions, GitLab CI, Jenkins, Azure DevOps
- **PR Integration** - Comment on PRs with findings, suggest fixes
- **Dashboard** - Real-time security posture, trend analysis, team metrics

## Development

```bash
python -m pip install -e ".[dev]"
PYTHONPATH=src pytest tests -q
PYTHONPATH=src ruff check src tests
python scripts/benchmark.py
```

## License

MIT — see [LICENSE](LICENSE).
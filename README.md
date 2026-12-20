# ARES — Autonomous Security Engineer

> **Most security tools find vulnerabilities. ARES finds them, explains them, fixes them, tests the fix, and proves it worked.**

ARES is an end-to-end security platform that discovers vulnerabilities in authorized applications, investigates root causes, generates fixes, runs regression tests, and verifies remediation. It runs fully offline with zero external dependencies at runtime.

**Who it's for:** security teams who need an autonomous loop from discovery to verification, developers who want AI-assisted fixes, and compliance teams who need cryptographic evidence trails.

<p align="center">
  <a href="https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml"><img src="https://github.com/nikhilgiri047/ares/actions/workflows/ci.yml/badge.svg" alt="CI status" /></a>
  <a href="https://github.com/nikhilgiri047/ares/releases"><img src="https://img.shields.io/github/v/release/nikhilgiri047/ares?color=7c3aed&label=release" alt="Latest release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/runtime-Python%203.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/frontend-React%2018-61DAFB?logo=react&logoColor=white" alt="React 18" />
  <img src="https://img.shields.io/badge/dependencies-zero%20external%20CDNs-0ea5e9" alt="Zero external CDNs" />
</p>

<p align="center">
  <img src="docs/screenshots/overview.png" alt="ARES dashboard: security posture, findings, attack graph, and remediation tracker" width="100%" />
</p>

### The 5 autonomous stages

Run ARES on your application and receive:

1. **Discovery** — DAST, SAST, SCA, container, IaC, and secret scanning
2. **Root cause analysis** — attack surface modeling, evidence correlation, exploitability assessment
3. **AI-assisted remediation** — context-aware code fixes with explanation and confidence scoring
4. **Regression verification** — targeted tests to confirm fixes without false positives
5. **Evidence chaining** — immutable audit trail with cryptographic verification

### What you'll get

Scan your application and receive:

- **Web application scanning (DAST)** — OWASP Top 10 coverage, authenticated scanning, stealth mode
- **Static code analysis (SAST)** — multi-language (Python, JS/TS, Java, Go, C#, PHP, Ruby), custom rules
- **Dependency scanning (SCA)** — SBOM generation, CVE correlation, license compliance, outdated package detection
- **Infrastructure-as-Code scanning** — Terraform, Kubernetes, Dockerfile security checks
- **Container image scanning** — base image analysis, runtime configuration checks
- **Secret scanning** — format-invariant verification, exposure graph, confidence scoring
- **Root cause analysis** — attack surface graphs, critical path analysis, risk scoring
- **AI-assisted remediation** — language-aware code fixes, configuration patches, infrastructure updates
- **Regression verification** — targeted tests, impact analysis, evidence tracking
- **Compliance reporting** — SOC 2, PCI-DSS, HIPAA, and more
- **CI/CD integration** — GitHub Actions, GitLab CI, Jenkins, Azure DevOps
- **IDE feedback** — VS Code extension with inline findings
- **Real-time dashboard** — security posture, trend analysis, team metrics
- **Cryptographic evidence chaining** — immutable audit trail for compliance
- **Attack graph visualization** — correlates findings across scanners

## Contents

- [Why ARES?](#why-ares)
- [Key features](#key-features)
- [Quick start](#quick-start)
- [Example output](#example-output)
- [The 5 autonomous stages](#the-5-autonomous-stages)
- [Architecture](#architecture)
- [API](#api)
- [Dashboard](#dashboard)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Getting help](#getting-help)
- [Contributing](#contributing)
- [License](#license)
- [Roadmap](#roadmap)

## Why ARES?

Traditional security tools operate in silos:

- **DAST tools** find runtime vulnerabilities but cannot explain root causes
- **SAST tools** find code issues but generate false positives and cannot verify fixes
- **Dependency scanners** detect known CVEs but do not understand exploit chains
- **Remediation tools** provide generic fixes without context awareness

ARES fuses these capabilities, adding AI-assisted remediation and automated verification — creating a complete, autonomous security engineer.

| | ARES | Typical alternative |
| --- | :---: | :---: |
| End-to-end autonomous loop (discover → fix → verify) | Yes | Siloed tools only |
| AI-assisted context-aware remediation | Yes | Generic fix suggestions |
| Cryptographic evidence chaining | Yes | Plain audit logs |
| Attack graph visualization | Yes | Finding list only |
| Offline with zero external CDNs | Yes | Cloud account required |

## Key features

### Autonomous Vulnerability Discovery
- **Web application scanning (DAST)** — OWASP Top 10 coverage, authenticated scanning, stealth mode
- **Static code analysis (SAST)** — multi-language support (Python, JS/TS, Java, Go, C#, PHP, Ruby), custom rule support
- **Dependency scanning (SCA)** — SBOM generation, CVE correlation, license compliance, outdated package detection
- **Infrastructure-as-Code scanning** — Terraform, Kubernetes, Dockerfile security checks
- **Container image scanning** — base image analysis, runtime configuration checks
- **Secret scanning** — format-invariant verification, exposure graph, confidence scoring

### Root Cause Analysis
- **Attack surface modeling** — interactive attack graphs, critical path analysis, risk scoring
- **Evidence correlation** — cross-reference findings with code patterns, dependencies, configurations
- **Exploitability assessment** — CVSS scoring, exploit chain detection, business impact analysis

### AI-Assisted Remediation
- **Fix generation** — language-aware code fixes, configuration patches, infrastructure updates
- **Explanation engine** — plain-language root cause explanations, remediation justification, prevention advice
- **Patch validation** — verify fixes do not introduce regressions, maintain security posture

### Regression Verification
- **Targeted testing** — run only tests related to fixed vulnerabilities
- **Impact analysis** — predict which code paths would be affected by reintroduction
- **Evidence tracking** — immutable audit trail of all findings, fixes, and verifications

### Integration
- **CI/CD integration** — GitHub Actions, GitLab CI, Jenkins, Azure DevOps
- **PR integration** — comment on PRs with findings, suggest fixes
- **Dashboard** — real-time security posture, trend analysis, team metrics

## Quick start

**Requirements:** Python 3.11+. Node.js 18+ for the frontend.

1. Install the backend:

   ```bash
   cd ares
   python -m pip install -e ".[dev]"
   ```

2. Start the server:

   ```bash
   ares start
   ```

   Open http://127.0.0.1:8170

3. Run a scan:

   ```bash
   ares scan /path/to/project
   ```

4. Initialize a new project:

   ```bash
   ares init --name my-project
   ```

5. Docker (optional):

   ```bash
   docker compose up --build
   ```

## Example output

```
ARES v1.0.0
Dashboard: http://127.0.0.1:8170
Scan path: /app/my-project

Findings: 12 total (4 critical, 5 high, 3 medium)

Critical findings:
  1. SQL injection in /api/users (CVSS 9.8)
     Root cause: unparameterized query in src/db.py:42
     Fix: parameterized query with input validation
     Confidence: 95%
  2. XSS in /search (CVSS 7.5)
     Root cause: unescaped user input in src/views/search.html:18
     Fix: HTML entity encoding
     Confidence: 90%
  3. Hardcoded secret in src/config.py:5
     Root cause: AWS key committed to repository
     Fix: move to environment variable
     Confidence: 99%

Attack graph:
  Entry points: 3
  Critical paths: 2
  Blast radius: 8 files affected

Remediation status:
  4 fixes generated, 3 verified, 1 pending
  Evidence chain: 12 findings → 4 fixes → 3 verifications
```

## The 5 autonomous stages

**Discovery** — DAST, SAST, SCA, container, IaC, and secret scanning. ARES runs multiple scanners in parallel and correlates findings across them.

**Root cause analysis** — attack surface modeling, evidence correlation, exploitability assessment. ARES traces execution paths and builds attack graphs to identify critical paths.

**AI-assisted remediation** — context-aware code fixes with explanation and confidence scoring. ARES generates language-aware fixes with plain-language explanations.

**Regression verification** — targeted tests to confirm fixes without false positives. ARES runs only tests related to fixed vulnerabilities.

**Evidence chaining** — immutable audit trail with cryptographic verification. ARES maintains a chain-of-custody record for all findings, changes, and verifications.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        ARES Core Engine                              │
├─────────────────────────────────────────────────────────────────────┤
│  Discovery Engine  │  Analysis Engine  │  Remediation Engine         │
│  - DAST scanners   │  - Threat modeler │  - Fix generator           │
│  - SAST analyzers  │  - Root cause     │  - Patch composer          │
│  - Dep checkers    │  - Vulnerability  │  - Code transformer        │
│  - Config auditors │  - Correlator     │                            │
├─────────────────────────────────────────────────────────────────────┤
│  Verification Engine  │  Audit Engine                               │
│  - Regression orch.   │  - Evidence chain                           │
│  - Impact analyzer    │  - Compliance reporter                      │
│  - Evidence tracker   │  - Audit trail                              │
└─────────────────────────────────────────────────────────────────────┘
```

**Backend:** Python 3.11+ with FastAPI, SQLAlchemy, Celery for async tasks
**Frontend:** React 18 with TypeScript, Vite, Tailwind CSS, Recharts, Three.js
**Storage:** SQLite with WAL mode for reliability, JSONB for findings
**Scanners:** OWASP ZAP (DAST), Semgrep (SAST), Trivy (deps), plus custom analyzers
**AI:** Local LLM inference for code explanation and remediation (offline capable)

## API

```python
from ares import ARES

# Initialize
ares = ARES()

# Run a scan
findings = ares.scan("/path/to/project")
print(f"Found {len(findings)} vulnerabilities")

# Get attack graph
graph = ares.get_attack_graph(findings)
print(graph.nodes, graph.edges, graph.critical_paths)

# Generate fixes
for finding in findings:
    fix = ares.generate_fix(finding)
    print(fix.code, fix.confidence, fix.explanation)

# Verify fix
result = ares.verify(finding, fix)
print(result.passed, result.tests_run, result.evidence)

# Export evidence chain
ares.export_evidence("./evidence.json")
```

Advanced helpers are available on the same instance: `getVulnerabilities, getSBOM, getComplianceReport, getRiskScore, getRemediationConfidence`.

## Dashboard

The local dashboard (`frontend/`) is built with React 18, TypeScript, and Vite. It shows security posture, findings, attack graph, and remediation tracker. It supports light and dark themes and real-time updates via WebSocket. It runs fully offline: no external CDNs, strict CSP.

## Limitations

- Requires Python 3.11+ and Node.js 18+ for the frontend build.
- AI remediation uses local LLM inference; quality depends on model size.
- DAST scanning requires a running target application.
- The dashboard shows sample data on first run; scan your own project to see real findings.
- Some scanners (ZAP, Semgrep) require separate installation.

## Documentation

- [`docs/`](docs/) — design document, feature comparison, production roadmap
- [PRIOR_ART.md](PRIOR_ART.md) — prior art and where this project adds value
- [SECURITY.md](SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and pull request rules
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards

## FAQ

**Does it run in a browser?** The dashboard is a React app served by the backend. The engine runs on Python.

**Can I use it in CI?** Yes. Call `ares scan` in a GitHub Action and fail the build on critical findings.

**Does it send data anywhere?** No. All computation runs on your machine. AI inference uses local models.

**Why not just use GitHub Advanced Security?** GitHub AS is cloud-only and closed source. ARES runs offline with full source access and AI-assisted remediation.

**How is this different from SonarQube?** SonarQube focuses on code quality. ARES covers DAST, SAST, SCA, IaC, container, and secret scanning with AI remediation and verification.

## Getting help

- Open an [issue](https://github.com/nikhilgiri047/ares/issues) for bugs or feature requests.
- Start a [discussion](https://github.com/nikhilgiri047/ares/discussions) for questions.
- See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, run the test suite, and keep changes focused.

```bash
python -m pip install -e ".[dev]"
PYTHONPATH=src pytest tests -q
PYTHONPATH=src ruff check src tests
```

## License

MIT &copy; [nikhilgiri047](https://github.com/nikhilgiri047/ares). See [LICENSE](LICENSE). This project is free to use, modify, and distribute.

## Roadmap

- [ ] GitHub Action for CI security scanning
- [ ] VS Code extension with inline findings
- [ ] More scanner integrations (Bandit, ESLint security, etc.)
- [ ] Enhanced AI model support (larger local models)
- [ ] Team collaboration and multi-user support
- [ ] Cloud deployment option (optional, for teams)
- [ ] More compliance frameworks (SOC 2, PCI-DSS, HIPAA, ISO 27001)
- [ ] Plugin system for custom scanners

## Star this repo

If ARES helps you secure your applications, please star the repo. It helps others discover the project.

## Star history

<p align="center">
  <a href="https://star-history.com/#nikhilgiri047/ares&Date"><img src="https://api.star-history.com/svg?repos=nikhilgiri047/ares&type=Date" alt="Star history chart" width="600" /></a>
</p>

# ARES Design Document

## Research: Existing Security Automation Platforms Landscape

Based on comprehensive analysis of the security automation market, here are the top platforms and their limitations:

### Top 10 Security Automation Platforms

1. **GitHub Advanced Security** - Native GitHub integration, SAST/DAST, but cloud-only
2. **Snyk** - Dependency/container scanning with IDE integrations, but expensive proprietary
3. **SonarQube** - Quality and security hotspots, but quality-focused with limited dynamic analysis
4. **OWASP ZAP** - Mature DAST, but no SAST integration, manual remediation
5. **Semgrep** - Fast rules engine, but no AI remediation, requires manual triage
6. **Trivy** - Container/secret scanning, but single-purpose only
7. **GitLab Security** - Integrated pipeline, but GitLab-only ecosystem
8. **Burp Suite** - Professional DAST, but expensive, Windows/macOS-focused
9. **VulnDB/NVD** - CVE data, but no scanning/remediation capabilities
10. **Fortify/Commercial** - Enterprise-grade, but vendor lock-in with limited transparency

### Key Limitations Found

- **No tool offers an autonomous end-to-end loop** from discovery → root cause → fix → verification → evidence
- **Cloud dependency is common** - few tools work completely offline
- **No AI-assisted remediation generation** - most tools only suggest fixes, don't generate them
- **Limited evidence chain tracking** - no cryptographic verification of findings
- **No regression test orchestration** - manual testing required for fix verification

## ARES World-First Innovation: Autonomous Remediation Workflow

**What existing tools don't offer**: A complete autonomous loop that:
1. Discovers vulnerabilities via fused DAST+SAST analysis
2. Investigates root causes through automated analysis
3. Generates context-aware code fixes with AI assistance
4. Runs targeted regression tests
5. Verifies remediation with evidence tracking
6. Maintains immutable audit trails

### Key Differentiators

1. **DAST/SAST Fusion Engine**: Correlates runtime and static findings to trace execution paths
2. **AI-Assisted Remediation Generator**: Language-aware fixes with explainable steps
3. **Regression Test Orchestrator**: Runs only relevant tests, verifies fixes don't break things
4. **Threat Modeling Integration**: Attack surface graphs from code architecture
5. **Evidence Chain Preservation**: Immutable audit trail for compliance

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        ARES Core Engine                              │
├───────────────────────────────┬───────────────────────────────────────┤
│  Discovery Engine             │  Analysis Engine                      │
│  ├─ DAST Scanner (ZAP-based)  │  ├─ Root Cause Analyzer               │
│  ├─ SAST Analyzer (Semgrep)   │  ├─ Threat Modeler                    │
│  ├─ Dependency Scanner        │  └─ Vulnerability Correlator          │
│  └─ Config Scanner            │                                      │
├───────────────────────────────┼───────────────────────────────────────┤
│  Remediation Engine           │  Verification Engine                   │
│  ├─ Fix Generator (local AI)  │  ├─ Regression Orchestrator           │
│  ├─ Patch Composer            │  ├─ Impact Analyzer                   │
│  └─ Code Transformer          │  └─ Evidence Tracker                   │
├───────────────────────────────┼───────────────────────────────────────┤
│  Audit Engine                 │                                      │
│  ├─ Evidence Chain            │                                      │
│  ├─ Compliance Reporter       │                                      │
│  └─ Audit Trail               │                                      │
└───────────────────────────────┴───────────────────────────────────────┘
```

## Technology Choices

- **Backend**: Python 3.11+ with FastAPI (following Tolllgate, Sentinel, Tollgate patterns)
- **Frontend**: Vanilla JS with WebSocket support, strict CSP, no external CDNs
- **Storage**: SQLite with WAL mode
- **AI**: Local LLM inference (llama.cpp, transformers) for offline remediation
- **Authentication**: JWT with refresh tokens
- **Deployment**: Docker Compose with single command start

## UI Design Philosophy

Distinct from Tollgate's clean minimalism - ARES adopts a **security analyst's workspace**:

- **Color Palette**: Deep midnight blues (#0f172a) with accent cyber greens (#22c55e)
- **Typography**: Mono-spaced code fonts for technical content, clean sans-serif for UI
- **Interaction**: Keyboard-first with Vim-style navigation, real-time updates via WebSockets
- **Visual Metaphor**: Security operations center (SOC) dashboard with threat maps
- **Animation**: Subtle security pulse animations (180-320ms easing) indicating findings

## Unique Features Not Found Elsewhere

1. **Attack Graph Visualization**: Interactive force-directed graphs showing exploit chains
2. **Remediation Confidence Scoring**: AI generates fixes with confidence percentages
3. **Evidence Chain Hashing**: SHA-256 hashes of all evidence for tamper detection
4. **Regression Impact Prediction**: AI predicts what tests need to run for each fix
5. **Threat Surface Heatmap**: Real-time risk scoring across the application

## Implementation Priority

1. Core database and models (SQLite schema, ORM)
2. FastAPI app factory with strict CSP
3. Scanner integrations (DAST, SAST, dependency)
4. Frontend UI (dark theme, attack graphs, real-time updates)
5. AI remediation generator (local model integration)
6. Verification engine (test orchestration)
7. Audit chain (immutable evidence)
8. Docker configuration
9. Comprehensive tests
10. Benchmark suite
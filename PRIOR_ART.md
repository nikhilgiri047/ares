# Prior Art Analysis

## Existing Tools

| Tool | Focus | Gap |
|------|-------|-----|
| OWASP ZAP | DAST scanning | No AI remediation, no verification |
| Semgrep | SAST analysis | No DAST correlation, no fix generation |
| Trivy | Dependency scanning | No code-level analysis, no exploit chains |
| SonarQube | Code quality | No DAST, no autonomous remediation |
| Snyk | Vulnerability management | Cloud-dependent, no offline mode |

## ARES's Unique Value

1. **DAST/SAST Fusion**: Correlates dynamic runtime findings with static code analysis
2. **AI-Assisted Remediation**: Generates context-aware code fixes with explanations
3. **Regression Verification**: Automatically runs targeted tests to verify fixes
4. **Threat Modeling Integration**: Builds attack surface graphs and identifies critical paths
5. **Evidence Chain Preservation**: Maintains verifiable chain-of-custody records
6. **Offline Capability**: Local LLM inference, no cloud dependency
7. **Zero External CDNs**: Strict CSP, all assets self-hosted

## Gap Summary

ARES fills the gap between siloed security tools (DAST, SAST, dependency scanners) by fusing these capabilities with AI-assisted remediation and automated verification - creating a complete, autonomous security engineer.

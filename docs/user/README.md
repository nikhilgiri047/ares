# ARES User Documentation

Welcome to ARES (Advanced Risk Evaluation System) - the world's most advanced security platform with attack graph correlation.

## Table of Contents

- [Getting Started](#getting-started)
- [Quick Start](#quick-start)
- [Scanning](#scanning)
- [Attack Graphs](#attack-graphs)
- [Vulnerability Management](#vulnerability-management)
- [SBOM Generation](#sbom-generation)
- [Reports](#reports)
- [Collaboration](#collaboration)
- [Integrations](#integrations)

## Getting Started

### Prerequisites

- An ARES account (sign up at [https://ares-platform.com](https://ares-platform.com))
- API key or OAuth credentials
- Repository access for scanning

### Authentication

ARES supports multiple authentication methods:

1. **API Key** - For programmatic access
2. **OAuth 2.0** - For web and mobile applications
3. **SSO** - Enterprise SAML/OIDC support

See [Authentication Guide](authentication.md) for detailed instructions.

## Quick Start

### 1. Your First Scan

```bash
curl -X POST https://api.ares-platform.com/v1/scanner/scan \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "repo_url": "https://github.com/your-org/your-repo",
    "branch": "main",
    "scan_types": ["sast", "dependency"]
  }'
```

### 2. View Results

```bash
curl https://api.ares-platform.com/v1/scanner/scan/scan_abc123/findings \
  -H "Authorization: Bearer YOUR_API_KEY"
```

### 3. Generate Attack Graph

```bash
curl -X POST https://api.ares-platform.com/v1/attack-graph \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"scan_id": "scan_abc123"}'
```

## Scanning

### Scan Types

ARES supports multiple scan types:

- **SAST** - Static Application Security Testing
- **Dependency** - Dependency vulnerability scanning
- **Container** - Container image scanning
- **IaC** - Infrastructure as Code scanning
- **Secret** - Secret detection

### Scan Configuration

Configure scans with custom parameters:

```json
{
  "repo_url": "https://github.com/user/repo",
  "branch": "main",
  "scan_types": ["sast", "dependency"],
  "config": {
    "depth": 3,
    "exclude_paths": ["tests/*", "vendor/*"],
    "severity_threshold": "medium"
  }
}
```

### Scan Status

Monitor scan progress:

```bash
GET /v1/scanner/scan/{scan_id}
```

Returns:
- `status`: queued, running, completed, failed
- `progress`: Percentage complete
- `estimated_completion`: ETA

## Attack Graphs

### What are Attack Graphs?

Attack graphs visualize how vulnerabilities connect and can be exploited together. This is a **world-first feature** unique to ARES.

### Creating Attack Graphs

```bash
POST /v1/attack-graph
```

### Correlating Findings

ARES automatically correlates findings to identify attack paths:

```bash
POST /v1/attack-graph/{graph_id}/correlate
```

### 3D Visualization

Use the web UI to explore attack graphs in 3D with Three.js.

## Vulnerability Management

### Viewing Vulnerabilities

```bash
GET /v1/vulnerabilities?severity=high
```

### Updating Status

```bash
PATCH /v1/vulnerabilities/{vuln_id}
```

```json
{
  "status": "in_progress",
  "assignee": "user@example.com"
}
```

### Marking as Fixed

```bash
POST /v1/vulnerabilities/{vuln_id}/fix
```

## SBOM Generation

### Generate SBOM

```bash
POST /v1/sbom/generate
```

```json
{
  "repo_url": "https://github.com/user/repo",
  "format": "cyclonedx",
  "include_vulnerabilities": true
}
```

### Supported Formats

- CycloneDX
- SPDX
- SWID

## Reports

### Generate Report

```bash
POST /v1/report/generate
```

```json
{
  "scan_id": "scan_abc123",
  "format": "pdf",
  "include_attack_graph": true,
  "include_remediation": true
}
```

### Report Formats

- PDF
- HTML
- JSON
- CSV

## Collaboration

### Real-time Collaboration

ARES supports real-time collaborative editing of findings and reports.

### Sharing

Share scans and reports with team members using roles and permissions.

## Integrations

### Supported Integrations

- **Jira** - Create issues from findings
- **Slack** - Notifications
- **PagerDuty** - Alerting
- **ServiceNow** - Ticket management
- **GitHub** - PR comments

### Setting Up Integrations

See [Integrations Guide](integrations.md) for detailed setup instructions.

## Support

- Documentation: [https://docs.ares-platform.com](https://docs.ares-platform.com)
- Support Email: support@ares-platform.com
- Community: [https://community.ares-platform.com](https://community.ares-platform.com)

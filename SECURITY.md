# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in ARES, please report it responsibly.

### How to Report

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Contact the maintainer directly or use GitHub's private vulnerability reporting.
3. Include as much detail as possible: steps to reproduce, affected versions, potential impact.

### Response Timeline

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 7 days
- **Fix and Release**: Within 30 days for critical issues

### Supported Versions

| Version | Supported |
|---------|-----------|
| 1.0.x   | Yes       |

## Security Best Practices

- Always validate scan targets before starting analysis
- Do not scan systems without proper authorization
- Keep the tool updated to the latest version
- Review all generated fixes before applying to production

## Data Handling

- ARES stores scan findings locally and in SQLite
- No data is transmitted to external services without explicit consent
- All findings are encrypted at rest

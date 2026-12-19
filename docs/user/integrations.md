# Integrations Guide

ARES integrates with popular tools to streamline your security workflow.

## Jira Integration

### Setup

1. Navigate to Settings > Integrations
2. Enable Jira integration
3. Provide Jira instance URL and API token
4. Configure project mapping

### Creating Issues from Findings

Findings can be automatically created as Jira issues:

```json
{
  "integration_id": "jira-1",
  "project_key": "SEC",
  "issue_type": "Bug",
  "priority_mapping": {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low"
  }
}
```

### Syncing Status

ARES can sync finding status with Jira issue status:

- `open` → `To Do`
- `in_progress` → `In Progress`
- `fixed` → `Done`
- `closed` → `Closed`

## Slack Integration

### Setup

1. Navigate to Settings > Integrations
2. Enable Slack integration
3. Install ARES Slack app
4. Configure notification channels

### Notification Types

- **New findings** - Posted when new vulnerabilities are found
- **Scan completed** - Scan completion notifications
- **Critical alerts** - Immediate alerts for critical findings
- **Daily digest** - Daily summary of activity

### Slack Commands

ARES Slack bot supports commands:

- `/ares scan <repo>` - Start a scan
- `/ares status <scan_id>` - Check scan status
- `/ares findings <scan_id>` - Get findings
- `/ares graph <scan_id>` - Generate attack graph

## PagerDuty Integration

### Setup

1. Navigate to Settings > Integrations
2. Enable PagerDuty integration
3. Provide PagerDuty API key
4. Configure service mapping

### Alert Rules

Configure when to trigger PagerDuty alerts:

- Critical findings
- High-severity findings in production
- Attack graph correlations with high risk score

## ServiceNow Integration

### Setup

1. Navigate to Settings > Integrations
2. Enable ServiceNow integration
3. Provide ServiceNow instance URL and credentials
4. Configure table mapping

### Ticket Creation

Findings can be created as ServiceNow incidents with custom fields:

```json
{
  "table": "incident",
  "fields": {
    "urgency": "1",
    "impact": "2",
    "assignment_group": "security_team"
  }
}
```

## GitHub Integration

### Setup

1. Navigate to Settings > Integrations
2. Enable GitHub integration
3. Install ARES GitHub app
4. Configure repository access

### PR Comments

ARES can comment on PRs with security findings:

```json
{
  "enabled": true,
  "severity_threshold": "high",
  "comment_template": "Security finding detected: {title}"
}
```

### Status Checks

ARES can add status checks to PRs:

```json
{
  "enabled": true,
  "block_on_failure": true,
  "check_name": "ARES Security Scan"
}
```

## Webhooks

### Creating Webhooks

```bash
POST /v1/webhooks
```

```json
{
  "url": "https://your-webhook-endpoint.com/hook",
  "events": ["scan.completed", "finding.created"],
  "secret": "webhook_secret"
}
```

### Webhook Events

- `scan.completed` - Scan finished
- `finding.created` - New finding
- `finding.updated` - Finding updated
- `attack_graph.created` - Attack graph created

### Webhook Payload

```json
{
  "event": "scan.completed",
  "timestamp": "2024-12-16T00:00:00Z",
  "data": {
    "scan_id": "scan_abc123",
    "status": "completed",
    "findings_count": 5
  }
}
```

## Troubleshooting

### Integration Not Working

**Solution:**
- Check integration credentials
- Verify network connectivity
- Review integration logs in Settings
- Contact support if issues persist

### Webhook Not Triggering

**Solution:**
- Verify webhook URL is accessible
- Check event configuration
- Review webhook delivery logs
- Test webhook with test payload

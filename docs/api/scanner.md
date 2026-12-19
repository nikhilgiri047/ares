# Scanner API

## Create Scan

Create a new security scan on a repository.

```http
POST /v1/scanner/scan
```

### Request Body

```json
{
  "repo_url": "https://github.com/user/repo",
  "branch": "main",
  "scan_types": ["sast", "dependency", "container"],
  "config": {
    "depth": 3,
    "exclude_paths": ["tests/*", "vendor/*"]
  }
}
```

### Response

```json
{
  "success": true,
  "data": {
    "scan_id": "scan_abc123",
    "status": "queued",
    "created_at": "2024-12-16T00:00:00Z",
    "estimated_duration": 120
  },
  "error": null,
  "metadata": {
    "request_id": "req_xyz789",
    "timestamp": "2024-12-16T00:00:00Z"
  }
}
```

## Get Scan Status

Get the status of a scan.

```http
GET /v1/scanner/scan/{scan_id}
```

### Response

```json
{
  "success": true,
  "data": {
    "scan_id": "scan_abc123",
    "status": "running",
    "progress": 45,
    "started_at": "2024-12-16T00:00:00Z",
    "estimated_completion": "2024-12-16T00:02:00Z"
  },
  "error": null,
  "metadata": {}
}
```

## Get Scan Findings

Get findings from a completed scan.

```http
GET /v1/scanner/scan/{scan_id}/findings
```

### Query Parameters

- `severity` - Filter by severity (critical, high, medium, low)
- `limit` - Maximum number of findings (default: 100)
- `offset` - Pagination offset (default: 0)

### Response

```json
{
  "success": true,
  "data": {
    "findings": [
      {
        "id": "finding_1",
        "severity": "high",
        "title": "SQL Injection Vulnerability",
        "location": "src/auth/login.py:45",
        "description": "Potential SQL injection in user authentication",
        "cve_id": "CVE-2024-12345",
        "attack_graph_id": "node_abc123"
      }
    ],
    "total": 5,
    "filtered": 2
  },
  "error": null,
  "metadata": {}
}
```

## Delete Scan

Delete a scan and its findings.

```http
DELETE /v1/scanner/scan/{scan_id}
```

### Response

```json
{
  "success": true,
  "data": {
    "deleted": true
  },
  "error": null,
  "metadata": {}
}
```

# Attack Graph API

## Create Attack Graph

Create an attack graph from scan findings.

```http
POST /v1/attack-graph
```

### Request Body

```json
{
  "scan_id": "scan_abc123",
  "config": {
    "include_dependencies": true,
    "max_depth": 5,
    "correlation_threshold": 0.7
  }
}
```

### Response

```json
{
  "success": true,
  "data": {
    "graph_id": "graph_xyz789",
    "nodes_count": 25,
    "edges_count": 40,
    "created_at": "2024-12-16T00:00:00Z"
  },
  "error": null,
  "metadata": {}
}
```

## Get Attack Graph

Get attack graph details.

```http
GET /v1/attack-graph/{graph_id}
```

### Response

```json
{
  "success": true,
  "data": {
    "graph_id": "graph_xyz789",
    "nodes": [
      {
        "id": "node_1",
        "type": "vulnerability",
        "severity": "high",
        "title": "SQL Injection",
        "location": "src/auth/login.py:45"
      }
    ],
    "edges": [
      {
        "from": "node_1",
        "to": "node_2",
        "relationship": "exploits"
      }
    ]
  },
  "error": null,
  "metadata": {}
}
```

## Correlate Findings

Correlate findings in the attack graph.

```http
POST /v1/attack-graph/{graph_id}/correlate
```

### Request Body

```json
{
  "algorithm": "path-based",
  "threshold": 0.8
}
```

### Response

```json
{
  "success": true,
  "data": {
    "correlations": [
      {
        "finding_ids": ["finding_1", "finding_2"],
        "correlation_score": 0.92,
        "attack_path": ["node_1", "node_2", "node_3"]
      }
    ]
  },
  "error": null,
  "metadata": {}
}
```

## Get Attack Paths

Get critical attack paths from the graph.

```http
GET /v1/attack-graph/{graph_id}/paths
```

### Query Parameters

- `limit` - Maximum number of paths (default: 10)
- `min_severity` - Minimum severity (default: high)

### Response

```json
{
  "success": true,
  "data": {
    "paths": [
      {
        "path_id": "path_1",
        "nodes": ["node_1", "node_2", "node_3"],
        "risk_score": 0.95,
        "criticality": "critical"
      }
    ]
  },
  "error": null,
  "metadata": {}
}
```

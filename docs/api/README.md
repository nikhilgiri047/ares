# ARES API Documentation

ARES (Advanced Risk Evaluation System) provides a comprehensive REST API for security scanning, vulnerability management, attack graph analysis, and more.

## Base URL

```
https://api.ares-platform.com/v1
```

## Authentication

All API requests require authentication using an API key or OAuth 2.0 token.

### API Key Authentication

```http
Authorization: Bearer YOUR_API_KEY
```

### OAuth 2.0 Authentication

```http
Authorization: Bearer YOUR_ACCESS_TOKEN
```

## Rate Limiting

- **Default**: 1000 requests per hour per user
- **API Keys**: 10,000 requests per hour
- **IP-based**: 100 requests per hour

Rate limit headers are included in all responses:

```http
X-RateLimit-Limit: 1000
X-RateLimit-Remaining: 999
X-RateLimit-Reset: 1702732800
```

## Response Format

All API responses follow this format:

```json
{
  "success": true,
  "data": {},
  "error": null,
  "metadata": {
    "request_id": "req_abc123",
    "timestamp": "2024-12-16T00:00:00Z"
  }
}
```

## Error Handling

Error responses include:

```json
{
  "success": false,
  "data": null,
  "error": {
    "code": "INVALID_INPUT",
    "message": "Invalid input parameter",
    "details": {}
  },
  "metadata": {
    "request_id": "req_abc123",
    "timestamp": "2024-12-16T00:00:00Z"
  }
}
```

## API Endpoints

### Scanner API

- `POST /scanner/scan` - Create a new scan
- `GET /scanner/scan/{scan_id}` - Get scan status
- `GET /scanner/scan/{scan_id}/findings` - Get scan findings
- `DELETE /scanner/scan/{scan_id}` - Delete a scan

### Attack Graph API

- `POST /attack-graph` - Create attack graph
- `GET /attack-graph/{graph_id}` - Get attack graph
- `POST /attack-graph/{graph_id}/correlate` - Correlate findings
- `GET /attack-graph/{graph_id}/paths` - Get attack paths

### Vulnerability Management API

- `GET /vulnerabilities` - List vulnerabilities
- `GET /vulnerabilities/{vuln_id}` - Get vulnerability details
- `PATCH /vulnerabilities/{vuln_id}` - Update vulnerability
- `POST /vulnerabilities/{vuln_id}/fix` - Mark as fixed

### SBOM API

- `POST /sbom/generate` - Generate SBOM
- `GET /sbom/{sbom_id}` - Get SBOM
- `GET /sbom/{sbom_id}/vulnerabilities` - Get SBOM vulnerabilities

### Report API

- `POST /report/generate` - Generate report
- `GET /report/{report_id}` - Get report
- `GET /report/{report_id}/download` - Download report

### User Management API

- `GET /users` - List users
- `POST /users` - Create user
- `GET /users/{user_id}` - Get user details
- `PATCH /users/{user_id}` - Update user

### Authentication API

- `POST /auth/login` - Login
- `POST /auth/logout` - Logout
- `POST /auth/refresh` - Refresh token
- `GET /auth/me` - Get current user

### RBAC API

- `GET /roles` - List roles
- `POST /roles` - Create role
- `POST /users/{user_id}/roles` - Assign role
- `DELETE /users/{user_id}/roles/{role_id}` - Revoke role

### Integration API

- `GET /integrations` - List integrations
- `POST /integrations` - Enable integration
- `DELETE /integrations/{integration_id}` - Disable integration

### Webhook API

- `GET /webhooks` - List webhooks
- `POST /webhooks` - Create webhook
- `DELETE /webhooks/{webhook_id}` - Delete webhook

## SDKs

ARES provides official SDKs for:

- [Python SDK](../sdk/python/README.md)
- [JavaScript SDK](../sdk/javascript/README.md)
- [Go SDK](../sdk/go/README.md)
- [Java SDK](../sdk/java/README.md)
- [C# SDK](../sdk/csharp/README.md)

## Support

For API support, contact api-support@ares-platform.com or visit our [documentation portal](https://docs.ares-platform.com).

# Authentication API

## Login

Authenticate with username/password or SSO.

```http
POST /v1/auth/login
```

### Request Body (Username/Password)

```json
{
  "username": "user@example.com",
  "password": "secure_password"
}
```

### Request Body (SSO)

```json
{
  "sso_provider": "saml",
  "sso_token": "saml_token_placeholder"
}
```

### Response

```json
{
  "success": true,
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIs...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIs...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "user": {
      "id": "user_abc123",
      "username": "user@example.com",
      "roles": ["security_analyst"]
    }
  },
  "error": null,
  "metadata": {}
}
```

## Logout

Invalidate the current session.

```http
POST /v1/auth/logout
```

### Response

```json
{
  "success": true,
  "data": {
    "logged_out": true
  },
  "error": null,
  "metadata": {}
}
```

## Refresh Token

Refresh an access token using a refresh token.

```http
POST /v1/auth/refresh
```

### Request Body

```json
{
  "refresh_token": "eyJhbGciOiJIUzI1NiIs..."
}
```

### Response

```json
{
  "success": true,
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIs...",
    "token_type": "Bearer",
    "expires_in": 3600
  },
  "error": null,
  "metadata": {}
}
```

## Get Current User

Get information about the authenticated user.

```http
GET /v1/auth/me
```

### Response

```json
{
  "success": true,
  "data": {
    "id": "user_abc123",
    "username": "user@example.com",
    "roles": ["security_analyst"],
    "permissions": ["scan_create", "finding_read", "report_generate"],
    "created_at": "2024-01-01T00:00:00Z"
  },
  "error": null,
  "metadata": {}
}
```

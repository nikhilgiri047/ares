# Authentication Guide

ARES provides multiple authentication methods for different use cases.

## API Key Authentication

### Generating an API Key

1. Log in to the ARES web console
2. Navigate to Settings > API Keys
3. Click "Generate New Key"
4. Copy the key (you won't see it again)

### Using API Keys

Include the API key in the `Authorization` header:

```bash
curl -H "Authorization: Bearer YOUR_API_KEY" \
  https://api.ares-platform.com/v1/auth/me
```

### API Key Best Practices

- Store keys securely (environment variables, secret managers)
- Rotate keys regularly
- Use different keys for different environments
- Revoke unused keys

## OAuth 2.0 Authentication

### Authorization Code Flow

1. Redirect user to authorization URL:
   ```
   https://api.ares-platform.com/v1/oauth/authorize?
     client_id=YOUR_CLIENT_ID&
     redirect_uri=YOUR_REDIRECT_URI&
     response_type=code&
     scope=read write
   ```

2. Exchange authorization code for access token:
   ```bash
   POST /v1/oauth/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=authorization_code&
   code=AUTHORIZATION_CODE&
   redirect_uri=YOUR_REDIRECT_URI&
   client_id=YOUR_CLIENT_ID&
   client_secret=YOUR_CLIENT_SECRET
   ```

3. Use access token:
   ```bash
   curl -H "Authorization: Bearer ACCESS_TOKEN" \
     https://api.ares-platform.com/v1/auth/me
   ```

### Refreshing Tokens

Access tokens expire after 1 hour. Use the refresh token to get a new one:

```bash
POST /v1/auth/refresh
Content-Type: application/json

{
  "refresh_token": "REFRESH_TOKEN"
}
```

## SSO Authentication

### SAML SSO

ARES supports SAML 2.0 for enterprise SSO.

**Configuration:**

1. Contact ARES support to enable SAML
2. Provide your IdP metadata
3. Configure attribute mapping

**Login Flow:**

1. User initiates login
2. Redirected to IdP
3. User authenticates with IdP
4. Redirected back to ARES with SAML assertion
5. ARES validates assertion and creates session

### OIDC SSO

ARES supports OpenID Connect.

**Configuration:**

1. Register ARES as an OIDC client with your IdP
2. Provide client ID and secret to ARES
3. Configure redirect URIs

## Session Management

### Session Duration

- Default: 8 hours
- Configurable per organization

### Logout

```bash
POST /v1/auth/logout
```

### Session Security

- Sessions are invalidated on logout
- Sessions are invalidated on password change
- Sessions can be revoked from the admin console

## Troubleshooting

### Invalid API Key

**Error:** `401 Unauthorized - Invalid API key`

**Solution:**
- Verify the key is correct
- Check the key hasn't been revoked
- Ensure you're using the correct environment (staging/production)

### Token Expired

**Error:** `401 Unauthorized - Token expired`

**Solution:**
- Use the refresh token to get a new access token
- If refresh token is also expired, re-authenticate

### SSO Login Fails

**Error:** SSO redirect fails or returns error

**Solution:**
- Check IdP configuration
- Verify attribute mapping
- Contact ARES support

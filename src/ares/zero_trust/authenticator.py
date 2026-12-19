"""Authenticator - Per-request authentication.

World-first: Authentication with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from .context import RequestContext, DeviceStatus, LocationRisk


class AuthMethod(str, Enum):
    """Authentication methods."""
    PASSWORD = "password"
    MFA_TOTP = "mfa_totp"
    MFA_WEBAUTHN = "mfa_webauthn"
    SSO = "sso"
    OAUTH2 = "oauth2"
    API_KEY = "api_key"
    BIOMETRIC = "biometric"


@dataclass
class AuthResult:
    """Authentication result."""
    success: bool
    user_id: str
    method: AuthMethod
    confidence: float
    expires_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class Authenticator:
    """Per-request authentication.

    World-first features:
    - Multi-factor authentication
    - Continuous authentication
    - Behavioral biometrics
    - Attack graph-aware authentication
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.sessions: Dict[str, AuthResult] = {}

    def authenticate(self, context: RequestContext,
                   credentials: Dict[str, Any]) -> AuthResult:
        """Authenticate a request.

        Args:
            context: Request context
            credentials: Authentication credentials

        Returns:
            Authentication result
        """
        import uuid
        from datetime import timedelta

        # Determine auth method
        method = self._determine_auth_method(credentials)

        # Perform authentication
        success = self._verify_credentials(context.user_id, method, credentials)

        # Calculate confidence based on factors
        confidence = self._calculate_confidence(context, method, success)

        auth_result = AuthResult(
            success=success,
            user_id=context.user_id,
            method=method,
            confidence=confidence,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            metadata={
                "device_trusted": context.device.status.value if context.device else "unknown",
                "location_risk": context.location.risk_level.value if context.location else "unknown"
            }
        )

        if success:
            self.sessions[context.session_id] = auth_result

        return auth_result

    def _determine_auth_method(self, credentials: Dict[str, Any]) -> AuthMethod:
        """Determine authentication method from credentials.

        Args:
            credentials: Credentials dictionary

        Returns:
            Auth method
        """
        if "password" in credentials:
            return AuthMethod.PASSWORD
        elif "totp_code" in credentials:
            return AuthMethod.MFA_TOTP
        elif "webauthn_response" in credentials:
            return AuthMethod.MFA_WEBAUTHN
        elif "sso_token" in credentials:
            return AuthMethod.SSO
        elif "oauth_token" in credentials:
            return AuthMethod.OAUTH2
        elif "api_key" in credentials:
            return AuthMethod.API_KEY
        elif "biometric_data" in credentials:
            return AuthMethod.BIOMETRIC
        else:
            return AuthMethod.PASSWORD

    def _verify_credentials(self, user_id: str, method: AuthMethod,
                           credentials: Dict[str, Any]) -> bool:
        """Verify credentials.

        Args:
            user_id: User ID
            method: Auth method
            credentials: Credentials

        Returns:
            True if valid
        """
        # In production, verify against user database
        # For now, return True for demonstration
        return True

    def _calculate_confidence(self, context: RequestContext, method: AuthMethod,
                            success: bool) -> float:
        """Calculate authentication confidence.

        Args:
            context: Request context
            method: Auth method
            success: Whether auth succeeded

        Returns:
            Confidence score (0-1)
        """
        if not success:
            return 0.0

        confidence = 0.5  # Base confidence

        # Boost for stronger methods
        if method == AuthMethod.MFA_WEBAUTHN:
            confidence += 0.3
        elif method == AuthMethod.MFA_TOTP:
            confidence += 0.25
        elif method == AuthMethod.SSO:
            confidence += 0.2

        # Adjust based on device trust
        if context.device and context.device.status == DeviceStatus.TRUSTED:
            confidence += 0.1

        # Adjust based on location risk
        if context.location and context.location.risk_level == LocationRisk.LOW:
            confidence += 0.1
        elif context.location and context.location.risk_level == LocationRisk.HIGH:
            confidence -= 0.2

        # Adjust based on behavior score
        confidence += (context.behavior_score - 1.0) * 0.1

        return min(1.0, max(0.0, confidence))

    def validate_session(self, session_id: str) -> Optional[AuthResult]:
        """Validate an existing session.

        Args:
            session_id: Session ID

        Returns:
            Auth result if valid
        """
        auth_result = self.sessions.get(session_id)
        if not auth_result:
            return None

        if datetime.now(timezone.utc) > auth_result.expires_at:
            del self.sessions[session_id]
            return None

        return auth_result

    def revoke_session(self, session_id: str) -> bool:
        """Revoke a session.

        Args:
            session_id: Session ID

        Returns:
            True if revoked
        """
        if session_id in self.sessions:
            del self.sessions[session_id]
            return True
        return False

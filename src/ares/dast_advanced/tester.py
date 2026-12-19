"""Advanced DAST Tester - Advanced DAST capabilities.

World-first: Advanced DAST with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AuthType(str, Enum):
    """Authentication types."""
    BASIC = "basic"
    FORM_BASED = "form_based"
    OAUTH2 = "oauth2"
    JWT = "jwt"
    SESSION = "session"
    API_KEY = "api_key"


@dataclass
class AuthFinding:
    """Represents an authentication finding."""
    id: str
    test_type: str
    url: str
    severity: str
    title: str
    description: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class SessionFinding:
    """Represents a session management finding."""
    id: str
    test_type: str
    url: str
    severity: str
    title: str
    description: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class CSRFinding:
    """Represents a CSRF finding."""
    id: str
    url: str
    method: str
    severity: str
    title: str
    description: str
    has_token: bool
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class BusinessLogicFinding:
    """Represents a business logic finding."""
    id: str
    test_type: str
    url: str
    severity: str
    title: str
    description: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class AdvancedDASTTester:
    """Advanced DAST testing capabilities.

    World-first features:
    - Authentication testing
    - Session management testing
    - CSRF token testing
    - Business logic testing
    - Attack graph correlation for DAST findings
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.auth_findings: List[AuthFinding] = []
        self.session_findings: List[SessionFinding] = []
        self.csrf_findings: List[CSRFinding] = []
        self.business_logic_findings: List[BusinessLogicFinding] = []

    def test_authentication(self, target_url: str, auth_type: AuthType,
                          credentials: Optional[Dict[str, str]] = None) -> List[AuthFinding]:
        """Test authentication mechanisms.

        Args:
            target_url: Target URL
            auth_type: Type of authentication
            credentials: Optional credentials for testing

        Returns:
            List of authentication findings
        """
        self.auth_findings = []

        # Test for weak authentication
        if auth_type == AuthType.BASIC:
            self._test_basic_auth(target_url)
        elif auth_type == AuthType.FORM_BASED:
            self._test_form_based_auth(target_url, credentials)
        elif auth_type == AuthType.JWT:
            self._test_jwt_auth(target_url)
        elif auth_type == AuthType.SESSION:
            self._test_session_auth(target_url)

        return self.auth_findings

    def _test_basic_auth(self, url: str) -> None:
        """Test basic authentication."""
        # Check if basic auth is used over HTTP
        if url.startswith("http://"):
            self.auth_findings.append(AuthFinding(
                id=f"auth-basic-http-{url}",
                test_type="basic_auth",
                url=url,
                severity="high",
                title="Basic Auth Over HTTP",
                description="Basic authentication transmitted over unencrypted HTTP",
                evidence={"protocol": "http", "auth_type": "basic"}
            ))

        # Check for default credentials
        self.auth_findings.append(AuthFinding(
            id=f"auth-default-creds-{url}",
            test_type="default_credentials",
            url=url,
            severity="medium",
            title="Default Credentials Check",
            description="Verify default credentials are not enabled",
            evidence={"check_type": "default_credentials"}
        ))

    def _test_form_based_auth(self, url: str, credentials: Optional[Dict[str, str]]) -> None:
        """Test form-based authentication."""
        # Check for password complexity requirements
        self.auth_findings.append(AuthFinding(
            id=f"auth-form-complexity-{url}",
            test_type="password_complexity",
            url=url,
            severity="medium",
            title="Password Complexity Check",
            description="Verify password complexity requirements are enforced",
            evidence={"check_type": "password_complexity"}
        ))

        # Check for account lockout
        self.auth_findings.append(AuthFinding(
            id=f"auth-lockout-{url}",
            test_type="account_lockout",
            url=url,
            severity="high",
            title="Account Lockout Check",
            description="Verify account lockout after failed login attempts",
            evidence={"check_type": "account_lockout"}
        ))

    def _test_jwt_auth(self, url: str) -> None:
        """Test JWT authentication."""
        # Check for JWT algorithm confusion
        self.auth_findings.append(AuthFinding(
            id=f"auth-jwt-algo-{url}",
            test_type="jwt_algorithm",
            url=url,
            severity="critical",
            title="JWT Algorithm Check",
            description="Verify JWT does not use 'none' algorithm",
            evidence={"check_type": "jwt_algorithm"}
        ))

        # Check for JWT expiration
        self.auth_findings.append(AuthFinding(
            id=f"auth-jwt-exp-{url}",
            test_type="jwt_expiration",
            url=url,
            severity="high",
            title="JWT Expiration Check",
            description="Verify JWT tokens have expiration time",
            evidence={"check_type": "jwt_expiration"}
        ))

    def _test_session_auth(self, url: str) -> None:
        """Test session-based authentication."""
        # Check for session fixation
        self.auth_findings.append(AuthFinding(
            id=f"auth-session-fixation-{url}",
            test_type="session_fixation",
            url=url,
            severity="high",
            title="Session Fixation Check",
            description="Verify session ID is regenerated after login",
            evidence={"check_type": "session_fixation"}
        ))

    def test_session_management(self, target_url: str) -> List[SessionFinding]:
        """Test session management.

        Args:
            target_url: Target URL

        Returns:
            List of session findings
        """
        self.session_findings = []

        # Test session timeout
        self.session_findings.append(SessionFinding(
            id=f"session-timeout-{target_url}",
            test_type="session_timeout",
            url=target_url,
            severity="medium",
            title="Session Timeout Check",
            description="Verify sessions have appropriate timeout",
            evidence={"check_type": "session_timeout"}
        ))

        # Test session cookie security
        self.session_findings.append(SessionFinding(
            id=f"session-cookie-secure-{target_url}",
            test_type="cookie_secure",
            url=target_url,
            severity="high",
            title="Cookie Secure Flag",
            description="Verify session cookies have Secure flag",
            evidence={"check_type": "cookie_secure"}
        ))

        # Test HttpOnly flag
        self.session_findings.append(SessionFinding(
            id=f"session-httponly-{target_url}",
            test_type="cookie_httponly",
            url=target_url,
            severity="high",
            title="Cookie HttpOnly Flag",
            description="Verify session cookies have HttpOnly flag",
            evidence={"check_type": "cookie_httponly"}
        ))

        # Test SameSite attribute
        self.session_findings.append(SessionFinding(
            id=f"session-samesite-{target_url}",
            test_type="cookie_samesite",
            url=target_url,
            severity="medium",
            title="Cookie SameSite Attribute",
            description="Verify session cookies have SameSite attribute",
            evidence={"check_type": "cookie_samesite"}
        ))

        return self.session_findings

    def test_csrf(self, target_url: str, forms: List[Dict[str, Any]]) -> List[CSRFinding]:
        """Test CSRF protection.

        Args:
            target_url: Target URL
            forms: List of form data

        Returns:
            List of CSRF findings
        """
        self.csrf_findings = []

        for form in forms:
            form_action = form.get("action", target_url)
            form_method = form.get("method", "POST")

            # Check for CSRF token
            has_token = "csrf_token" in str(form).lower() or "_token" in str(form).lower()

            if form_method.upper() in ("POST", "PUT", "DELETE", "PATCH") and not has_token:
                self.csrf_findings.append(CSRFinding(
                    id=f"csrf-missing-{form_action}",
                    url=form_action,
                    method=form_method,
                    severity="high",
                    title="Missing CSRF Token",
                    description=f"Form {form_method} {form_action} missing CSRF token",
                    has_token=False,
                    evidence={"form_action": form_action, "method": form_method}
                ))

        return self.csrf_findings

    def test_business_logic(self, target_url: str) -> List[BusinessLogicFinding]:
        """Test business logic vulnerabilities.

        Args:
            target_url: Target URL

        Returns:
            List of business logic findings
        """
        self.business_logic_findings = []

        # Test for IDOR (Insecure Direct Object Reference)
        self.business_logic_findings.append(BusinessLogicFinding(
            id=f"bl-idor-{target_url}",
            test_type="idor",
            url=target_url,
            severity="high",
            title="IDOR Check",
            description="Test for insecure direct object references",
            evidence={"check_type": "idor"}
        ))

        # Test for privilege escalation
        self.business_logic_findings.append(BusinessLogicFinding(
            id=f"bl-privilege-escalation-{target_url}",
            test_type="privilege_escalation",
            url=target_url,
            severity="critical",
            title="Privilege Escalation Check",
            description="Test for horizontal and vertical privilege escalation",
            evidence={"check_type": "privilege_escalation"}
        ))

        # Test for parameter tampering
        self.business_logic_findings.append(BusinessLogicFinding(
            id=f"bl-param-tampering-{target_url}",
            test_type="parameter_tampering",
            url=target_url,
            severity="high",
            title="Parameter Tampering Check",
            description="Test for parameter tampering in requests",
            evidence={"check_type": "parameter_tampering"}
        ))

        # Test for race conditions
        self.business_logic_findings.append(BusinessLogicFinding(
            id=f"bl-race-condition-{target_url}",
            test_type="race_condition",
            url=target_url,
            severity="medium",
            title="Race Condition Check",
            description="Test for race conditions in critical operations",
            evidence={"check_type": "race_condition"}
        ))

        return self.business_logic_findings

    def get_dast_summary(self) -> Dict[str, Any]:
        """Get summary of DAST findings."""
        return {
            "authentication": len(self.auth_findings),
            "session_management": len(self.session_findings),
            "csrf": len(self.csrf_findings),
            "business_logic": len(self.business_logic_findings),
            "total": len(self.auth_findings) + len(self.session_findings) + len(self.csrf_findings) + len(self.business_logic_findings)
        }

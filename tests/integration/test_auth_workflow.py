"""Integration tests for authentication workflow."""

import pytest
from src.ares.auth.sso.sso_manager import SSOManager
from src.ares.auth.rbac.rbac import RBACManager
from src.ares.auth.rbac.permissions import ResourceType, Action
from src.ares.audit.audit_logger import AuditLogger


@pytest.fixture
def sso_manager():
    """SSO manager fixture."""
    return SSOManager()


@pytest.fixture
def rbac_manager():
    """RBAC manager fixture."""
    return RBACManager()


@pytest.fixture
def audit_logger():
    """Audit logger fixture."""
    return AuditLogger()


def test_sso_login_workflow(sso_manager, rbac_manager, audit_logger):
    """Test SSO login and authorization workflow."""
    provider = sso_manager.oidc_provider.register_provider(
        name="Test OIDC",
        issuer_url="https://idp.example.com",
        client_id="client-id",
        client_secret="client-secret",
        scopes=["openid", "profile"],
        redirect_uri="http://127.0.0.1:8170/callback",
    )

    sso_config = sso_manager.configure_sso(
        enabled=True,
        default_provider=provider.id,
        providers=[provider.id],
    )

    assert sso_config.enabled is True
    login_url = sso_manager.get_login_url()
    assert login_url.startswith("https://idp.example.com/authorize")

    callback_data = {"code": "auth_code_placeholder"}
    session_data = sso_manager.process_callback(provider.id, callback_data)
    assert session_data["user_id"] is not None

    audit_logger.set_context(user_id=session_data["user_id"], ip_address="127.0.0.1")
    event = audit_logger.log_login(session_data["user_id"], success=True)
    assert event.user_id == session_data["user_id"]
    assert len(audit_logger.get_events()) == 1

    has_permission = rbac_manager.check_permission(
        user_id=session_data["user_id"],
        resource_type=ResourceType.SCAN,
        action=Action.READ,
    )

    assert isinstance(has_permission, bool)
    audit_logger.clear_context()


def test_role_assignment_workflow(rbac_manager, audit_logger):
    """Test role assignment workflow."""
    user_id = "user-1"

    audit_logger.set_context(user_id="admin", ip_address="127.0.0.1")

    assignment = rbac_manager.role_manager.assign_role(
        user_id=user_id,
        role_id="security_analyst",
        assigned_by="admin",
    )

    assert assignment.user_id == user_id
    assert assignment.role_id == "security_analyst"

    audit_logger.log_role_assigned(user_id, "security_analyst")

    permissions = rbac_manager.role_manager.get_user_permissions(user_id)
    assert isinstance(permissions, list)
    assert "scan_create" in permissions
    assert rbac_manager.check_permission(
        user_id,
        ResourceType.SCAN,
        Action.CREATE,
    ) is True

    audit_logger.clear_context()

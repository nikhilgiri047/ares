"""Integration tests for authentication workflow."""

import pytest
from src.ares.auth.sso.sso_manager import SSOManager
from src.ares.auth.rbac.rbac import RBACManager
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
    # Configure SSO
    sso_config = sso_manager.configure_sso(
        enabled=True,
        default_provider="oidc-1",
        providers=["oidc-1"]
    )

    assert sso_config.enabled is True

    # Simulate SSO callback
    callback_data = {"code": "auth_code_placeholder"}
    session_data = sso_manager.process_callback("oidc-1", callback_data)

    assert session_data["user_id"] is not None

    # Set audit context
    audit_logger.set_context(
        user_id=session_data["user_id"],
        ip_address="127.0.0.1"
    )

    # Log login
    audit_logger.log_login(session_data["user_id"], success=True)

    # Check permissions
    has_permission = rbac_manager.check_permission(
        user_id=session_data["user_id"],
        resource_type=rbac_manager.permission_manager.ResourceType.SCAN,
        action=rbac_manager.permission_manager.Action.READ
    )

    assert isinstance(has_permission, bool)

    # Clear context
    audit_logger.clear_context()


def test_role_assignment_workflow(rbac_manager, audit_logger):
    """Test role assignment workflow."""
    user_id = "user-1"

    # Set audit context
    audit_logger.set_context(user_id="admin", ip_address="127.0.0.1")

    # Assign role
    assignment = rbac_manager.role_manager.assign_role(
        user_id=user_id,
        role_id="security_analyst",
        assigned_by="admin"
    )

    assert assignment.user_id == user_id
    assert assignment.role_id == "security_analyst"

    # Log role assignment
    audit_logger.log_role_assigned(user_id, "security_analyst")

    # Check user permissions
    permissions = rbac_manager.role_manager.get_user_permissions(user_id)
    assert isinstance(permissions, list)

    # Clear context
    audit_logger.clear_context()

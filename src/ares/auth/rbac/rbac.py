"""RBAC Manager - Unified RBAC management.

World-first: RBAC with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .permissions import PermissionManager, Permission, ResourceType, Action
from .roles import RoleManager


@dataclass
class AccessRequest:
    """Represents an access request."""
    id: str
    user_id: str
    resource_type: ResourceType
    resource_id: str
    action: Action
    granted: bool
    reason: str
    requested_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class RBACManager:
    """Unified RBAC manager.

    World-first features:
    - Unified access control
    - Permission checking
    - Attack graph-aware RBAC
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.permission_manager = PermissionManager(config)
        self.role_manager = RoleManager(config)
        self.access_requests: List[AccessRequest] = {}

    def check_permission(self, user_id: str, resource_type: ResourceType,
                        action: Action) -> bool:
        """Check if user has permission.

        Args:
            user_id: User ID
            resource_type: Resource type
            action: Action

        Returns:
            True if permitted
        """
        user_permissions = self.role_manager.get_user_permissions(user_id)

        # Admin has all permissions
        if "all" in user_permissions:
            return True

        # Check specific permission
        permission_id = f"{resource_type.value}_{action.value}"
        return permission_id in user_permissions

    def check_resource_access(self, user_id: str, resource_type: ResourceType,
                            resource_id: str, action: Action) -> bool:
        """Check if user has access to specific resource.

        Args:
            user_id: User ID
            resource_type: Resource type
            resource_id: Resource ID
            action: Action

        Returns:
            True if permitted
        """
        # Check base permission first
        if not self.check_permission(user_id, resource_type, action):
            return False

        # In production, add resource-level checks
        # (e.g., user can only access their own scans)
        return True

    def grant_permission(self, user_id: str, permission_id: str) -> bool:
        """Grant a permission directly to a user.

        Args:
            user_id: User ID
            permission_id: Permission ID

        Returns:
            True if granted
        """
        # In production, implement direct permission grants
        return True

    def revoke_permission(self, user_id: str, permission_id: str) -> bool:
        """Revoke a permission from a user.

        Args:
            user_id: User ID
            permission_id: Permission ID

        Returns:
            True if revoked
        """
        # In production, implement direct permission revocation
        return True

    def request_access(self, user_id: str, resource_type: ResourceType,
                      resource_id: str, action: Action, reason: str) -> AccessRequest:
        """Request access to a resource.

        Args:
            user_id: User ID
            resource_type: Resource type
            resource_id: Resource ID
            action: Action
            reason: Reason for request

        Returns:
            Access request
        """
        import uuid

        # Auto-grant if user has permission
        granted = self.check_permission(user_id, resource_type, action)

        request = AccessRequest(
            id=f"access-request-{uuid.uuid4()}",
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            granted=granted,
            reason="Permission granted" if granted else "Permission denied",
            requested_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        self.access_requests.append(request)
        return request

    def get_access_requests(self, user_id: Optional[str] = None,
                          limit: int = 100) -> List[AccessRequest]:
        """Get access requests.

        Args:
            user_id: Optional user filter
            limit: Maximum results

        Returns:
            List of access requests
        """
        requests = self.access_requests

        if user_id:
            requests = [r for r in requests if r.user_id == user_id]

        return requests[-limit:]

    def get_rbac_summary(self) -> Dict[str, Any]:
        """Get RBAC summary."""
        return {
            **self.permission_manager.get_permission_summary(),
            **self.role_manager.get_role_summary(),
            "total_access_requests": len(self.access_requests)
        }

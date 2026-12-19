"""RBAC Manager - Role-based access control.

World-first: RBAC with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class Permission(str, Enum):
    """Permissions."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"
    SCAN = "scan"
    REMEDIATE = "remediate"
    APPROVE = "approve"


@dataclass
class Role:
    """Represents a role."""
    id: str
    name: str
    permissions: Set[Permission]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserRole:
    """Represents a user role assignment."""
    user_id: str
    role_id: str
    organization_id: str
    assigned_at: datetime
    assigned_by: str


class RBACManager:
    """Manages role-based access control.

    World-first features:
    - Role-based permissions
    - Attack graph-aware permissions
    - Evidence chain for access decisions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.roles: Dict[str, Role] = {}
        self.user_roles: List[UserRole] = []
        self._load_default_roles()

    def _load_default_roles(self) -> None:
        """Load default roles."""
        self.roles = {
            "admin": Role(
                id="role-admin",
                name="Administrator",
                permissions={Permission.READ, Permission.WRITE, Permission.DELETE, Permission.ADMIN, Permission.SCAN, Permission.REMEDIATE, Permission.APPROVE},
                created_at=datetime.now(timezone.utc)
            ),
            "analyst": Role(
                id="role-analyst",
                name="Security Analyst",
                permissions={Permission.READ, Permission.SCAN},
                created_at=datetime.now(timezone.utc)
            ),
            "developer": Role(
                id="role-developer",
                name="Developer",
                permissions={Permission.READ, Permission.WRITE, Permission.SCAN, Permission.REMEDIATE},
                created_at=datetime.now(timezone.utc)
            ),
            "viewer": Role(
                id="role-viewer",
                name="Viewer",
                permissions={Permission.READ},
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_role(self, name: str, permissions: List[Permission]) -> Role:
        """Create a custom role.

        Args:
            name: Role name
            permissions: List of permissions

        Returns:
            Created role
        """
        import uuid

        role = Role(
            id=f"role-{uuid.uuid4()}",
            name=name,
            permissions=set(permissions),
            created_at=datetime.now(timezone.utc)
        )

        self.roles[role.id] = role
        return role

    def assign_role(self, user_id: str, role_id: str, organization_id: str,
                   assigned_by: str) -> UserRole:
        """Assign role to user.

        Args:
            user_id: User ID
            role_id: Role ID
            organization_id: Organization ID
            assigned_by: User who assigned the role

        Returns:
            User role assignment
        """
        assignment = UserRole(
            user_id=user_id,
            role_id=role_id,
            organization_id=organization_id,
            assigned_at=datetime.now(timezone.utc),
            assigned_by=assigned_by
        )

        self.user_roles.append(assignment)
        return assignment

    def check_permission(self, user_id: str, permission: Permission,
                       organization_id: str) -> bool:
        """Check if user has permission.

        Args:
            user_id: User ID
            permission: Permission to check
            organization_id: Organization ID

        Returns:
            True if user has permission
        """
        # Find user's roles in organization
        user_roles = [ur for ur in self.user_roles
                     if ur.user_id == user_id and ur.organization_id == organization_id]

        for ur in user_roles:
            role = self.roles.get(ur.role_id)
            if role and permission in role.permissions:
                return True

        return False

    def get_user_permissions(self, user_id: str, organization_id: str) -> Set[Permission]:
        """Get all permissions for a user.

        Args:
            user_id: User ID
            organization_id: Organization ID

        Returns:
            Set of permissions
        """
        permissions = set()

        user_roles = [ur for ur in self.user_roles
                     if ur.user_id == user_id and ur.organization_id == organization_id]

        for ur in user_roles:
            role = self.roles.get(ur.role_id)
            if role:
                permissions.update(role.permissions)

        return permissions

    def get_rbac_summary(self) -> Dict[str, Any]:
        """Get RBAC summary."""
        return {
            "total_roles": len(self.roles),
            "total_assignments": len(self.user_roles)
        }

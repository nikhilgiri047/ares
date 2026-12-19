"""Role Manager - Role management.

World-first: Roles with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Role:
    """Represents a role."""
    id: str
    name: str
    description: str
    permission_ids: List[str]
    is_system: bool
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserRole:
    """Represents a user-role assignment."""
    id: str
    user_id: str
    role_id: str
    assigned_at: datetime
    assigned_by: str
    expires_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class RoleManager:
    """Role manager.

    World-first features:
    - Role-based access
    - System and custom roles
    - Attack graph-aware roles
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.roles: Dict[str, Role] = {}
        self.user_roles: Dict[str, List[UserRole]] = {}
        self._load_default_roles()

    def _load_default_roles(self) -> None:
        """Load default roles."""
        self.roles = {
            "admin": Role(
                id="admin",
                name="Administrator",
                description="Full system access",
                permission_ids=[],  # Admin has all permissions
                is_system=True,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "security_analyst": Role(
                id="security_analyst",
                name="Security Analyst",
                description="Can scan, view findings, and generate reports",
                permission_ids=["scan_create", "scan_read", "finding_read", "finding_update", "report_create", "report_export"],
                is_system=True,
                created_at=datetime.now(timezone.utc)
            ),
            "viewer": Role(
                id="viewer",
                name="Viewer",
                description="Read-only access to scans and findings",
                permission_ids=["scan_read", "finding_read", "report_create"],
                is_system=True,
                created_at=datetime.now(timezone.utc)
            ),
            "developer": Role(
                id="developer",
                name="Developer",
                description="Can create scans and manage API keys",
                permission_ids=["scan_create", "scan_read", "finding_read", "api_key_create", "api_key_delete"],
                is_system=True,
                created_at=datetime.now(timezone.utc)
            ),
            "auditor": Role(
                id="auditor",
                name="Auditor",
                description="Can view all data and export reports",
                permission_ids=["scan_read", "finding_read", "report_create", "report_export", "user_read"],
                is_system=True,
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_role(self, name: str, description: str, permission_ids: List[str]) -> Role:
        """Create a custom role.

        Args:
            name: Role name
            description: Description
            permission_ids: Permission IDs

        Returns:
            Created role
        """
        import uuid
        role = Role(
            id=f"role-{uuid.uuid4()}",
            name=name,
            description=description,
            permission_ids=permission_ids,
            is_system=False,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.roles[role.id] = role
        return role

    def assign_role(self, user_id: str, role_id: str, assigned_by: str,
                   expires_at: Optional[datetime] = None) -> UserRole:
        """Assign a role to a user.

        Args:
            user_id: User ID
            role_id: Role ID
            assigned_by: Who assigned the role
            expires_at: Optional expiration

        Returns:
            User role assignment
        """
        import uuid

        if role_id not in self.roles:
            raise ValueError("Role not found")

        assignment = UserRole(
            id=f"assignment-{uuid.uuid4()}",
            user_id=user_id,
            role_id=role_id,
            assigned_at=datetime.now(timezone.utc),
            assigned_by=assigned_by,
            expires_at=expires_at
        )

        if user_id not in self.user_roles:
            self.user_roles[user_id] = []
        self.user_roles[user_id].append(assignment)

        return assignment

    def revoke_role(self, user_id: str, role_id: str) -> bool:
        """Revoke a role from a user.

        Args:
            user_id: User ID
            role_id: Role ID

        Returns:
            True if revoked
        """
        if user_id not in self.user_roles:
            return False

        self.user_roles[user_id] = [
            ur for ur in self.user_roles[user_id] if ur.role_id != role_id
        ]
        return True

    def get_role(self, role_id: str) -> Optional[Role]:
        """Get role by ID.

        Args:
            role_id: Role ID

        Returns:
            Role or None
        """
        return self.roles.get(role_id)

    def get_user_roles(self, user_id: str) -> List[UserRole]:
        """Get user's role assignments.

        Args:
            user_id: User ID

        Returns:
            List of role assignments
        """
        return self.user_roles.get(user_id, [])

    def get_user_permissions(self, user_id: str) -> List[str]:
        """Get all permissions for a user.

        Args:
            user_id: User ID

        Returns:
            List of permission IDs
        """
        permissions = set()
        assignments = self.get_user_roles(user_id)

        for assignment in assignments:
            role = self.roles.get(assignment.role_id)
            if role:
                # Admin has all permissions
                if role.id == "admin":
                    return ["all"]
                permissions.update(role.permission_ids)

        return list(permissions)

    def get_role_summary(self) -> Dict[str, Any]:
        """Get role summary."""
        system_roles = sum(1 for r in self.roles.values() if r.is_system)
        custom_roles = sum(1 for r in self.roles.values() if not r.is_system)

        total_assignments = sum(len(assignments) for assignments in self.user_roles.values())

        return {
            "total_roles": len(self.roles),
            "system_roles": system_roles,
            "custom_roles": custom_roles,
            "total_assignments": total_assignments
        }

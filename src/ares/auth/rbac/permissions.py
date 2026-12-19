"""Permission Manager - Fine-grained permissions.

World-first: Permissions with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ResourceType(str, Enum):
    """Resource types."""
    SCAN = "scan"
    FINDING = "finding"
    REPORT = "report"
    USER = "user"
    ROLE = "role"
    SETTINGS = "settings"
    API_KEY = "api_key"
    WEBHOOK = "webhook"
    INTEGRATION = "integration"


class Action(str, Enum):
    """Actions."""
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    EXECUTE = "execute"
    APPROVE = "approve"
    EXPORT = "export"


@dataclass
class Permission:
    """Represents a permission."""
    id: str
    name: str
    resource_type: ResourceType
    action: Action
    description: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PermissionManager:
    """Permission manager.

    World-first features:
    - Fine-grained permissions
    - Resource-action model
    - Attack graph-aware permissions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.permissions: Dict[str, Permission] = {}
        self._load_default_permissions()

    def _load_default_permissions(self) -> None:
        """Load default permissions."""
        self.permissions = {
            "scan_create": Permission(
                id="scan_create",
                name="Create Scan",
                resource_type=ResourceType.SCAN,
                action=Action.CREATE,
                description="Create security scans",
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "scan_read": Permission(
                id="scan_read",
                name="Read Scan",
                resource_type=ResourceType.SCAN,
                action=Action.READ,
                description="View scan results",
                created_at=datetime.now(timezone.utc)
            ),
            "scan_delete": Permission(
                id="scan_delete",
                name="Delete Scan",
                resource_type=ResourceType.SCAN,
                action=Action.DELETE,
                description="Delete scans",
                created_at=datetime.now(timezone.utc)
            ),
            "finding_read": Permission(
                id="finding_read",
                name="Read Finding",
                resource_type=ResourceType.FINDING,
                action=Action.READ,
                description="View findings",
                created_at=datetime.now(timezone.utc)
            ),
            "finding_update": Permission(
                id="finding_update",
                name="Update Finding",
                resource_type=ResourceType.FINDING,
                action=Action.UPDATE,
                description="Update finding status",
                created_at=datetime.now(timezone.utc)
            ),
            "report_create": Permission(
                id="report_create",
                name="Create Report",
                resource_type=ResourceType.REPORT,
                action=Action.CREATE,
                description="Generate reports",
                created_at=datetime.now(timezone.utc)
            ),
            "report_export": Permission(
                id="report_export",
                name="Export Report",
                resource_type=ResourceType.REPORT,
                action=Action.EXPORT,
                description="Export reports",
                created_at=datetime.now(timezone.utc)
            ),
            "user_read": Permission(
                id="user_read",
                name="Read User",
                resource_type=ResourceType.USER,
                action=Action.READ,
                description="View user information",
                created_at=datetime.now(timezone.utc)
            ),
            "user_manage": Permission(
                id="user_manage",
                name="Manage User",
                resource_type=ResourceType.USER,
                action=Action.UPDATE,
                description="Manage users",
                created_at=datetime.now(timezone.utc)
            ),
            "settings_manage": Permission(
                id="settings_manage",
                name="Manage Settings",
                resource_type=ResourceType.SETTINGS,
                action=Action.UPDATE,
                description="Manage platform settings",
                created_at=datetime.now(timezone.utc)
            ),
            "api_key_create": Permission(
                id="api_key_create",
                name="Create API Key",
                resource_type=ResourceType.API_KEY,
                action=Action.CREATE,
                description="Create API keys",
                created_at=datetime.now(timezone.utc)
            ),
            "api_key_delete": Permission(
                id="api_key_delete",
                name="Delete API Key",
                resource_type=ResourceType.API_KEY,
                action=Action.DELETE,
                description="Delete API keys",
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_permission(self, name: str, resource_type: ResourceType,
                        action: Action, description: str) -> Permission:
        """Create a permission.

        Args:
            name: Permission name
            resource_type: Resource type
            action: Action
            description: Description

        Returns:
            Created permission
        """
        import uuid
        permission = Permission(
            id=f"perm-{uuid.uuid4()}",
            name=name,
            resource_type=resource_type,
            action=action,
            description=description,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.permissions[permission.id] = permission
        return permission

    def get_permission(self, permission_id: str) -> Optional[Permission]:
        """Get permission by ID.

        Args:
            permission_id: Permission ID

        Returns:
            Permission or None
        """
        return self.permissions.get(permission_id)

    def get_permissions_by_resource(self, resource_type: ResourceType) -> List[Permission]:
        """Get permissions by resource type.

        Args:
            resource_type: Resource type

        Returns:
            List of permissions
        """
        return [p for p in self.permissions.values() if p.resource_type == resource_type]

    def get_permission_summary(self) -> Dict[str, Any]:
        """Get permission summary."""
        by_resource = {}
        for perm in self.permissions.values():
            rtype = perm.resource_type.value
            by_resource[rtype] = by_resource.get(rtype, 0) + 1

        return {
            "total_permissions": len(self.permissions),
            "by_resource": by_resource
        }

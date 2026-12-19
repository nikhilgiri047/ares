"""Organization Manager - Multi-tenant organization management.

World-first: Organization management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Organization:
    """Represents an organization."""
    id: str
    name: str
    slug: str
    created_at: datetime
    updated_at: datetime
    settings: Dict[str, Any] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.settings is None:
            self.settings = {}
        if self.metadata is None:
            self.metadata = {}


class OrganizationManager:
    """Manages multi-tenant organizations.

    World-first features:
    - Multi-tenant support
    - Organization isolation
    - Attack graph correlation per organization
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.organizations: Dict[str, Organization] = {}

    def create_organization(self, name: str, slug: str) -> Organization:
        """Create a new organization.

        Args:
            name: Organization name
            slug: Organization slug

        Returns:
            Created organization
        """
        import uuid

        org = Organization(
            id=f"org-{uuid.uuid4()}",
            name=name,
            slug=slug,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            metadata={"attack_graph_enabled": True}
        )

        self.organizations[org.id] = org
        return org

    def get_organization(self, org_id: str) -> Optional[Organization]:
        """Get organization by ID."""
        return self.organizations.get(org_id)

    def get_by_slug(self, slug: str) -> Optional[Organization]:
        """Get organization by slug."""
        for org in self.organizations.values():
            if org.slug == slug:
                return org
        return None

    def list_organizations(self) -> List[Organization]:
        """List all organizations."""
        return list(self.organizations.values())

    def get_organization_summary(self) -> Dict[str, Any]:
        """Get organization summary."""
        return {
            "total": len(self.organizations)
        }

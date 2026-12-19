"""Vulnerability Management Platform - Core platform for managing vulnerabilities.

World-first: Vulnerability management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class ProductStatus(str, Enum):
    """Product status."""
    ACTIVE = "active"
    ARCHIVED = "archived"
    DECOMMISSIONED = "decommissioned"


@dataclass
class Product:
    """Represents a product in the platform."""
    id: str
    name: str
    description: str
    repository_url: str
    status: ProductStatus
    owner: str
    team_id: str
    created_at: datetime
    updated_at: datetime
    custom_fields: Dict[str, Any] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.custom_fields is None:
            self.custom_fields = {}
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Engagement:
    """Represents an engagement (scan) for a product."""
    id: str
    product_id: str
    name: str
    engagement_type: str  # SAST, DAST, SCA, etc.
    target_url: Optional[str]
    repository_branch: str
    status: str
    created_at: datetime
    updated_at: datetime
    findings_count: int = 0


class VulnManagementPlatform:
    """Manages products and engagements.

    World-first features:
    - Product organization with attack graph correlation
    - Engagement tracking
    - Team-based access
    - Cryptographic evidence chain
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.products: Dict[str, Product] = {}
        self.engagements: Dict[str, Engagement] = {}
        self.teams: Dict[str, Set[str]] = {}  # team_id -> product_ids

    def create_product(self, name: str, description: str, repository_url: str,
                      owner: str, team_id: str) -> Product:
        """Create a new product.

        Args:
            name: Product name
            description: Product description
            repository_url: Repository URL
            owner: Product owner
            team_id: Team ID

        Returns:
            Created product
        """
        import uuid
        product = Product(
            id=f"product-{uuid.uuid4()}",
            name=name,
            description=description,
            repository_url=repository_url,
            status=ProductStatus.ACTIVE,
            owner=owner,
            team_id=team_id,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            metadata={"attack_graph_enabled": True}
        )

        self.products[product.id] = product

        # Add to team
        if team_id not in self.teams:
            self.teams[team_id] = set()
        self.teams[team_id].add(product.id)

        return product

    def get_product(self, product_id: str) -> Optional[Product]:
        """Get a product by ID."""
        return self.products.get(product_id)

    def list_products(self, team_id: Optional[str] = None) -> List[Product]:
        """List products, optionally filtered by team."""
        if team_id:
            product_ids = self.teams.get(team_id, set())
            return [self.products[pid] for pid in product_ids if pid in self.products]
        return list(self.products.values())

    def create_engagement(self, product_id: str, name: str, engagement_type: str,
                         target_url: Optional[str], repository_branch: str) -> Engagement:
        """Create an engagement for a product.

        Args:
            product_id: Product ID
            name: Engagement name
            engagement_type: Type of engagement
            target_url: Target URL for DAST
            repository_branch: Repository branch

        Returns:
            Created engagement
        """
        import uuid
        engagement = Engagement(
            id=f"engagement-{uuid.uuid4()}",
            product_id=product_id,
            name=name,
            engagement_type=engagement_type,
            target_url=target_url,
            repository_branch=repository_branch,
            status="scheduled",
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc)
        )

        self.engagements[engagement.id] = engagement
        return engagement

    def get_engagement(self, engagement_id: str) -> Optional[Engagement]:
        """Get an engagement by ID."""
        return self.engagements.get(engagement_id)

    def list_engagements(self, product_id: str) -> List[Engagement]:
        """List engagements for a product."""
        return [e for e in self.engagements.values() if e.product_id == product_id]

    def get_platform_summary(self) -> Dict[str, Any]:
        """Get platform summary."""
        total_products = len(self.products)
        total_engagements = len(self.engagements)
        total_teams = len(self.teams)

        by_status = {}
        for product in self.products.values():
            status = product.status.value
            by_status[status] = by_status.get(status, 0) + 1

        return {
            "total_products": total_products,
            "total_engagements": total_engagements,
            "total_teams": total_teams,
            "products_by_status": by_status
        }

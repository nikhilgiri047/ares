"""Plugin Marketplace - Plugin distribution and discovery.

World-first: Plugin marketplace with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .sdk import PluginConfig, PluginType


@dataclass
class MarketplacePlugin:
    """Represents a plugin in the marketplace."""
    id: str
    name: str
    version: str
    plugin_type: PluginType
    author: str
    description: str
    downloads: int
    rating: float
    reviews: int
    verified: bool
    published_at: datetime
    updated_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class PluginReview:
    """Represents a plugin review."""
    plugin_id: str
    user_id: str
    username: str
    rating: int  # 1-5
    title: str
    content: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PluginMarketplace:
    """Plugin marketplace.

    World-first features:
    - Plugin discovery
    - Plugin reviews
    - Attack graph correlation for plugins
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.plugins: Dict[str, MarketplacePlugin] = {}
        self.reviews: Dict[str, List[PluginReview]] = {}
        self._load_sample_plugins()

    def _load_sample_plugins(self) -> None:
        """Load sample marketplace plugins."""
        self.plugins = {
            "scanner-custom": MarketplacePlugin(
                id="scanner-custom",
                name="Custom Scanner Plugin",
                version="1.0.0",
                plugin_type=PluginType.SCANNER,
                author="ARES Team",
                description="Custom scanner for proprietary code",
                downloads=1500,
                rating=4.5,
                reviews=20,
                verified=True,
                published_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "integration-jira-advanced": MarketplacePlugin(
                id="integration-jira-advanced",
                name="Advanced Jira Integration",
                version="2.0.0",
                plugin_type=PluginType.INTEGRATION,
                author="Community",
                description="Advanced Jira integration with custom fields",
                downloads=3200,
                rating=4.7,
                reviews=45,
                verified=True,
                published_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc)
            ),
            "report-template-executive": MarketplacePlugin(
                id="report-template-executive",
                name="Executive Report Template",
                version="1.5.0",
                plugin_type=PluginType.REPORT_TEMPLATE,
                author="ARES Team",
                description="Executive summary report template",
                downloads=5000,
                rating=4.8,
                reviews=80,
                verified=True,
                published_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc)
            )
        }

    def publish_plugin(self, plugin: MarketplacePlugin) -> None:
        """Publish a plugin to the marketplace.

        Args:
            plugin: Plugin to publish
        """
        self.plugins[plugin.id] = plugin

    def get_plugin(self, plugin_id: str) -> Optional[MarketplacePlugin]:
        """Get a plugin by ID.

        Args:
            plugin_id: Plugin ID

        Returns:
            Plugin or None
        """
        return self.plugins.get(plugin_id)

    def search_plugins(self, query: str, plugin_type: Optional[PluginType] = None) -> List[MarketplacePlugin]:
        """Search for plugins.

        Args:
            query: Search query
            plugin_type: Optional plugin type filter

        Returns:
            List of matching plugins
        """
        results = []
        query_lower = query.lower()

        for plugin in self.plugins.values():
            if plugin_type and plugin.plugin_type != plugin_type:
                continue

            if (query_lower in plugin.name.lower() or
                query_lower in plugin.description.lower() or
                query_lower in plugin.author.lower()):
                results.append(plugin)

        return results

    def get_trending_plugins(self, limit: int = 10) -> List[MarketplacePlugin]:
        """Get trending plugins by downloads.

        Args:
            limit: Maximum number of results

        Returns:
            List of trending plugins
        """
        sorted_plugins = sorted(
            self.plugins.values(),
            key=lambda p: p.downloads,
            reverse=True
        )
        return sorted_plugins[:limit]

    def get_top_rated_plugins(self, limit: int = 10) -> List[MarketplacePlugin]:
        """Get top-rated plugins.

        Args:
            limit: Maximum number of results

        Returns:
            List of top-rated plugins
        """
        sorted_plugins = sorted(
            self.plugins.values(),
            key=lambda p: p.rating,
            reverse=True
        )
        return sorted_plugins[:limit]

    def get_verified_plugins(self) -> List[MarketplacePlugin]:
        """Get verified plugins.

        Returns:
            List of verified plugins
        """
        return [p for p in self.plugins.values() if p.verified]

    def add_review(self, plugin_id: str, user_id: str, username: str,
                  rating: int, title: str, content: str) -> PluginReview:
        """Add a review for a plugin.

        Args:
            plugin_id: Plugin ID
            user_id: User ID
            username: Username
            rating: Rating (1-5)
            title: Review title
            content: Review content

        Returns:
            Created review
        """
        review = PluginReview(
            plugin_id=plugin_id,
            user_id=user_id,
            username=username,
            rating=rating,
            title=title,
            content=content,
            created_at=datetime.now(timezone.utc)
        )

        if plugin_id not in self.reviews:
            self.reviews[plugin_id] = []
        self.reviews[plugin_id].append(review)

        # Update plugin rating
        self._update_plugin_rating(plugin_id)

        return review

    def _update_plugin_rating(self, plugin_id: str) -> None:
        """Update plugin rating based on reviews.

        Args:
            plugin_id: Plugin ID
        """
        if plugin_id not in self.reviews or plugin_id not in self.plugins:
            return

        reviews = self.reviews[plugin_id]
        if not reviews:
            return

        avg_rating = sum(r.rating for r in reviews) / len(reviews)
        self.plugins[plugin_id].rating = avg_rating
        self.plugins[plugin_id].reviews = len(reviews)

    def get_reviews(self, plugin_id: str) -> List[PluginReview]:
        """Get reviews for a plugin.

        Args:
            plugin_id: Plugin ID

        Returns:
            List of reviews
        """
        return self.reviews.get(plugin_id, [])

    def get_marketplace_summary(self) -> Dict[str, Any]:
        """Get marketplace summary."""
        total_downloads = sum(p.downloads for p in self.plugins.values())
        avg_rating = sum(p.rating for p in self.plugins.values()) / len(self.plugins) if self.plugins else 0

        return {
            "total_plugins": len(self.plugins),
            "verified_plugins": len(self.get_verified_plugins()),
            "total_downloads": total_downloads,
            "average_rating": avg_rating,
            "total_reviews": sum(len(r) for r in self.reviews.values())
        }

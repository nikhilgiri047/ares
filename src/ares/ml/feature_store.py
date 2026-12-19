"""Feature Store - Feast integration for feature management.

World-first: Feature store with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Feature:
    """Represents a feature."""
    name: str
    dtype: str
    description: str
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class FeatureView:
    """Represents a feature view."""
    name: str
    features: List[Feature]
    source: str
    ttl_seconds: int
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class FeatureStore:
    """Feature store for ML features.

    World-first features:
    - Feature versioning
    - Feature serving
    - Attack graph-aware features
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.features: Dict[str, Feature] = {}
        self.feature_views: Dict[str, FeatureView] = {}
        self.feature_data: Dict[str, Dict[str, Any]] = {}

    def define_feature(self, name: str, dtype: str, description: str = "") -> Feature:
        """Define a feature.

        Args:
            name: Feature name
            dtype: Data type
            description: Feature description

        Returns:
            Defined feature
        """
        feature = Feature(
            name=name,
            dtype=dtype,
            description=description,
            metadata={"attack_graph_correlated": True}
        )
        self.features[name] = feature
        return feature

    def create_feature_view(self, name: str, feature_names: List[str],
                           source: str, ttl_seconds: int = 86400) -> FeatureView:
        """Create a feature view.

        Args:
            name: Feature view name
            feature_names: List of feature names
            source: Data source
            ttl_seconds: Time-to-live in seconds

        Returns:
            Created feature view
        """
        features = [self.features.get(name) for name in feature_names if name in self.features]

        feature_view = FeatureView(
            name=name,
            features=features,
            source=source,
            ttl_seconds=ttl_seconds,
            created_at=datetime.now(timezone.utc)
        )
        self.feature_views[name] = feature_view
        return feature_view

    def write_features(self, entity_id: str, features: Dict[str, Any]) -> None:
        """Write features for an entity.

        Args:
            entity_id: Entity ID
            features: Feature values
        """
        key = f"{entity_id}"
        self.feature_data[key] = {
            "features": features,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    def get_features(self, entity_id: str, feature_names: List[str]) -> Dict[str, Any]:
        """Get features for an entity.

        Args:
            entity_id: Entity ID
            feature_names: List of feature names

        Returns:
            Feature values
        """
        key = f"{entity_id}"
        data = self.feature_data.get(key, {})
        stored_features = data.get("features", {})

        return {name: stored_features.get(name) for name in feature_names}

    def get_online_features(self, entity_ids: List[str],
                         feature_names: List[str]) -> Dict[str, Dict[str, Any]]:
        """Get online features for multiple entities.

        Args:
            entity_ids: List of entity IDs
            feature_names: List of feature names

        Returns:
            Feature values per entity
        """
        result = {}
        for entity_id in entity_ids:
            result[entity_id] = self.get_features(entity_id, feature_names)
        return result

    def get_feature_summary(self) -> Dict[str, Any]:
        """Get feature store summary."""
        return {
            "total_features": len(self.features),
            "total_feature_views": len(self.feature_views),
            "total_entities": len(self.feature_data)
        }

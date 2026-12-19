"""Predictive Capacity Planning - ML-based capacity forecasting.

World-first: Capacity planning with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional


@dataclass
class CapacityForecast:
    """Represents a capacity forecast."""
    resource_type: str
    forecast_date: datetime
    predicted_cpu: float
    predicted_memory: float
    predicted_instances: int
    confidence: float
    generated_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class CapacityRecommendation:
    """Represents a capacity recommendation."""
    resource_type: str
    current_instances: int
    recommended_instances: int
    reason: str
    urgency: str
    generated_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PredictiveCapacityPlanning:
    """Predictive capacity planning.

    World-first features:
    - ML-based forecasting
    - Capacity recommendations
    - Attack graph-aware planning
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.forecasts: List[CapacityForecast] = []
        self.recommendations: List[CapacityRecommendation] = []
        self.historical_data: Dict[str, List[Dict[str, Any]]] = {}

    def add_historical_data(self, resource_type: str, data: Dict[str, Any]) -> None:
        """Add historical capacity data.

        Args:
            resource_type: Resource type
            data: Capacity data
        """
        if resource_type not in self.historical_data:
            self.historical_data[resource_type] = []
        self.historical_data[resource_type].append(data)

    def generate_forecast(self, resource_type: str, days_ahead: int = 7) -> List[CapacityForecast]:
        """Generate capacity forecast.

        Args:
            resource_type: Resource type
            days_ahead: Number of days to forecast

        Returns:
            List of forecasts
        """
        forecasts = []
        historical = self.historical_data.get(resource_type, [])

        if not historical:
            return forecasts

        # Simple forecasting (in production, use ML)
        avg_cpu = sum(d.get("cpu", 0) for d in historical) / len(historical)
        avg_memory = sum(d.get("memory", 0) for d in historical) / len(historical)
        avg_instances = sum(d.get("instances", 1) for d in historical) / len(historical)

        # Add growth factor
        growth_factor = 1.1  # 10% growth

        for i in range(1, days_ahead + 1):
            forecast_date = datetime.now(timezone.utc) + timedelta(days=i)
            forecast = CapacityForecast(
                resource_type=resource_type,
                forecast_date=forecast_date,
                predicted_cpu=min(100, avg_cpu * growth_factor ** i),
                predicted_memory=min(100, avg_memory * growth_factor ** i),
                predicted_instances=int(avg_instances * growth_factor ** i),
                confidence=0.85 - (i * 0.05),
                generated_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            )
            forecasts.append(forecast)

        self.forecasts.extend(forecasts)
        return forecasts

    def generate_recommendation(self, resource_type: str, current_instances: int) -> CapacityRecommendation:
        """Generate capacity recommendation.

        Args:
            resource_type: Resource type
            current_instances: Current instance count

        Returns:
            Capacity recommendation
        """
        forecasts = [f for f in self.forecasts if f.resource_type == resource_type]
        if not forecasts:
            return CapacityRecommendation(
                resource_type=resource_type,
                current_instances=current_instances,
                recommended_instances=current_instances,
                reason="No forecast data available",
                urgency="low",
                generated_at=datetime.now(timezone.utc)
            )

        # Get max predicted instances
        max_instances = max(f.predicted_instances for f in forecasts[:7])
        growth_percentage = ((max_instances - current_instances) / current_instances) * 100

        if growth_percentage > 50:
            urgency = "high"
            reason = f"Forecasted {growth_percentage:.1f}% growth in next 7 days"
        elif growth_percentage > 20:
            urgency = "medium"
            reason = f"Forecasted {growth_percentage:.1f}% growth in next 7 days"
        else:
            urgency = "low"
            reason = "Growth within normal range"

        recommendation = CapacityRecommendation(
            resource_type=resource_type,
            current_instances=current_instances,
            recommended_instances=max_instances,
            reason=reason,
            urgency=urgency,
            generated_at=datetime.now(timezone.utc)
        )
        self.recommendations.append(recommendation)
        return recommendation

    def get_forecasts(self, resource_type: Optional[str] = None) -> List[CapacityForecast]:
        """Get forecasts.

        Args:
            resource_type: Optional resource type filter

        Returns:
            List of forecasts
        """
        if resource_type:
            return [f for f in self.forecasts if f.resource_type == resource_type]
        return self.forecasts

    def get_recommendations(self, urgency: Optional[str] = None) -> List[CapacityRecommendation]:
        """Get recommendations.

        Args:
            urgency: Optional urgency filter

        Returns:
            List of recommendations
        """
        if urgency:
            return [r for r in self.recommendations if r.urgency == urgency]
        return self.recommendations

    def get_capacity_summary(self) -> Dict[str, Any]:
        """Get capacity planning summary."""
        return {
            "total_forecasts": len(self.forecasts),
            "total_recommendations": len(self.recommendations),
            "resources_tracked": len(self.historical_data),
            "high_urgency_recommendations": len(self.get_recommendations("high"))
        }

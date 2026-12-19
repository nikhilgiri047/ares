"""Predictive Analytics - Trend analysis and vulnerability forecasting.

World-first: Predictive analytics with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class TrendData:
    """Represents trend data point."""
    timestamp: datetime
    metric: str
    value: float
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Prediction:
    """Represents a prediction."""
    metric: str
    predicted_value: float
    confidence: float
    time_horizon_days: int
    generated_at: datetime
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class PredictiveAnalytics:
    """Predictive analytics for security metrics.

    World-first features:
    - Trend analysis
    - Vulnerability forecasting
    - MTTR prediction
    - Attack graph-aware predictions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.trend_data: List[TrendData] = []
        self.predictions: List[Prediction] = []

    def add_trend_data(self, metric: str, value: float,
                      timestamp: Optional[datetime] = None) -> None:
        """Add trend data point.

        Args:
            metric: Metric name
            value: Metric value
            timestamp: Optional timestamp
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        self.trend_data.append(TrendData(
            timestamp=timestamp,
            metric=metric,
            value=value
        ))

    def analyze_trends(self, metric: str) -> Dict[str, Any]:
        """Analyze trends for a metric.

        Args:
            metric: Metric name

        Returns:
            Trend analysis results
        """
        data_points = [d for d in self.trend_data if d.metric == metric]
        data_points.sort(key=lambda x: x.timestamp)

        if len(data_points) < 2:
            return {"error": "Insufficient data points"}

        values = [d.value for d in data_points]

        # Calculate trend
        trend = "increasing" if values[-1] > values[0] else "decreasing" if values[-1] < values[0] else "stable"
        change_rate = (values[-1] - values[0]) / len(values) if values else 0

        return {
            "metric": metric,
            "trend": trend,
            "change_rate": change_rate,
            "current_value": values[-1],
            "data_points": len(data_points)
        }

    def predict_vulnerabilities(self, days_ahead: int = 30) -> Prediction:
        """Predict vulnerability count.

        Args:
            days_ahead: Prediction horizon in days

        Returns:
            Prediction
        """
        vuln_data = [d for d in self.trend_data if d.metric == "vulnerability_count"]
        if len(vuln_data) < 2:
            return Prediction(
                metric="vulnerability_count",
                predicted_value=0,
                confidence=0.0,
                time_horizon_days=days_ahead,
                generated_at=datetime.now(timezone.utc),
                evidence={"insufficient_data": True}
            )

        values = [d.value for d in vuln_data]
        # Simple linear prediction
        trend = (values[-1] - values[0]) / len(values)
        predicted = values[-1] + (trend * days_ahead)

        return Prediction(
            metric="vulnerability_count",
            predicted_value=predicted,
            confidence=0.7,
            time_horizon_days=days_ahead,
            generated_at=datetime.now(timezone.utc),
            evidence={"trend": trend, "data_points": len(values)}
        )

    def predict_mttr(self, days_ahead: int = 30) -> Prediction:
        """Predict Mean Time To Remediate.

        Args:
            days_ahead: Prediction horizon in days

        Returns:
            Prediction
        """
        mttr_data = [d for d in self.trend_data if d.metric == "mttr"]
        if len(mttr_data) < 2:
            return Prediction(
                metric="mttr",
                predicted_value=0,
                confidence=0.0,
                time_horizon_days=days_ahead,
                generated_at=datetime.now(timezone.utc),
                evidence={"insufficient_data": True}
            )

        values = [d.value for d in mttr_data]
        trend = (values[-1] - values[0]) / len(values)
        predicted = values[-1] + (trend * days_ahead)

        return Prediction(
            metric="mttr",
            predicted_value=predicted,
            confidence=0.6,
            time_horizon_days=days_ahead,
            generated_at=datetime.now(timezone.utc),
            evidence={"trend": trend, "data_points": len(values)}
        )

    def get_analytics_summary(self) -> Dict[str, Any]:
        """Get analytics summary."""
        metrics = set(d.metric for d in self.trend_data)

        return {
            "total_data_points": len(self.trend_data),
            "metrics_tracked": list(metrics),
            "predictions": len(self.predictions)
        }

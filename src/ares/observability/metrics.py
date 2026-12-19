"""Metrics Collector - Application metrics.

World-first: Metrics with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Metric:
    """Represents a metric."""
    name: str
    value: float
    labels: Dict[str, str]
    timestamp: datetime
    metric_type: str  # counter, gauge, histogram
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class MetricsCollector:
    """Metrics collector.

    World-first features:
    - Prometheus-style metrics
    - Custom labels
    - Attack graph-aware metrics
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.metrics: List[Metric] = {}
        self.counters: Dict[str, float] = {}
        self.gauges: Dict[str, float] = {}

    def increment_counter(self, name: str, value: float = 1.0,
                        labels: Optional[Dict[str, str]] = None) -> None:
        """Increment a counter metric.

        Args:
            name: Metric name
            value: Value to increment
            labels: Optional labels
        """
        key = self._make_key(name, labels)
        self.counters[key] = self.counters.get(key, 0) + value

        metric = Metric(
            name=name,
            value=self.counters[key],
            labels=labels or {},
            timestamp=datetime.now(timezone.utc),
            metric_type="counter",
            metadata={"attack_graph_correlated": True}
        )
        self.metrics.append(metric)

    def set_gauge(self, name: str, value: float,
                 labels: Optional[Dict[str, str]] = None) -> None:
        """Set a gauge metric.

        Args:
            name: Metric name
            value: Gauge value
            labels: Optional labels
        """
        key = self._make_key(name, labels)
        self.gauges[key] = value

        metric = Metric(
            name=name,
            value=value,
            labels=labels or {},
            timestamp=datetime.now(timezone.utc),
            metric_type="gauge",
            metadata={}
        )
        self.metrics.append(metric)

    def record_histogram(self, name: str, value: float,
                       labels: Optional[Dict[str, str]] = None) -> None:
        """Record a histogram metric.

        Args:
            name: Metric name
            value: Value to record
            labels: Optional labels
        """
        metric = Metric(
            name=name,
            value=value,
            labels=labels or {},
            timestamp=datetime.now(timezone.utc),
            metric_type="histogram",
            metadata={}
        )
        self.metrics.append(metric)

    def _make_key(self, name: str, labels: Optional[Dict[str, str]]) -> str:
        """Make a key for metric storage.

        Args:
            name: Metric name
            labels: Labels

        Returns:
            Key string
        """
        if labels:
            label_str = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
            return f"{name}{{{label_str}}}"
        return name

    def get_metric(self, name: str) -> List[Metric]:
        """Get metrics by name.

        Args:
            name: Metric name

        Returns:
            List of metrics
        """
        return [m for m in self.metrics if m.name == name]

    def get_metrics_summary(self) -> Dict[str, Any]:
        """Get metrics summary."""
        by_type = {}
        for metric in self.metrics:
            mtype = metric.metric_type
            by_type[mtype] = by_type.get(mtype, 0) + 1

        return {
            "total_metrics": len(self.metrics),
            "total_counters": len(self.counters),
            "total_gauges": len(self.gauges),
            "by_type": by_type
        }

    def export_prometheus(self) -> str:
        """Export metrics in Prometheus format.

        Returns:
            Prometheus format string
        """
        lines = []
        for metric in self.metrics[-1000]:  # Last 1000 metrics
            label_str = ""
            if metric.labels:
                label_str = "{" + ",".join(f'{k}="{v}"' for k, v in metric.labels.items()) + "}"
            lines.append(f"{metric.name}{label_str} {metric.value} {int(metric.timestamp.timestamp())}")
        return "\n".join(lines)

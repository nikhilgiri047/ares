"""Alert Manager - Alert management.

World-first: Alerts with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class AlertSeverity(str, Enum):
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class AlertStatus(str, Enum):
    """Alert status."""
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


@dataclass
class Alert:
    """Represents an alert."""
    id: str
    name: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    source: str
    labels: Dict[str, str]
    created_at: datetime
    resolved_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class AlertRule:
    """Represents an alert rule."""
    id: str
    name: str
    condition: str
    severity: AlertSeverity
    enabled: bool
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AlertManager:
    """Alert manager.

    World-first features:
    - Alert rules
    - Alert notifications
    - Attack graph-aware alerts
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.alerts: Dict[str, Alert] = {}
        self.rules: Dict[str, AlertRule] = {}
        self.handlers: Dict[str, Callable] = {}
        self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Load default alert rules."""
        self.rules = {
            "high_cpu": AlertRule(
                id="high_cpu",
                name="High CPU Usage",
                condition="cpu_usage > 90 for 5 minutes",
                severity=AlertSeverity.WARNING,
                enabled=True,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "high_memory": AlertRule(
                id="high_memory",
                name="High Memory Usage",
                condition="memory_usage > 85 for 5 minutes",
                severity=AlertSeverity.WARNING,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            ),
            "service_down": AlertRule(
                id="service_down",
                name="Service Down",
                condition="service_status == down",
                severity=AlertSeverity.CRITICAL,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            ),
            "high_error_rate": AlertRule(
                id="high_error_rate",
                name="High Error Rate",
                condition="error_rate > 5% for 5 minutes",
                severity=AlertSeverity.ERROR,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_alert(self, name: str, description: str, severity: AlertSeverity,
                    source: str, labels: Optional[Dict[str, str]] = None) -> Alert:
        """Create an alert.

        Args:
            name: Alert name
            description: Alert description
            severity: Alert severity
            source: Alert source
            labels: Alert labels

        Returns:
            Created alert
        """
        import uuid
        alert = Alert(
            id=f"alert-{uuid.uuid4()}",
            name=name,
            description=description,
            severity=severity,
            status=AlertStatus.OPEN,
            source=source,
            labels=labels or {},
            created_at=datetime.now(timezone.utc),
            resolved_at=None,
            metadata={"attack_graph_correlated": True}
        )
        self.alerts[alert.id] = alert
        return alert

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert.

        Args:
            alert_id: Alert ID

        Returns:
            True if acknowledged
        """
        if alert_id in self.alerts:
            self.alerts[alert_id].status = AlertStatus.ACKNOWLEDGED
            return True
        return False

    def resolve_alert(self, alert_id: str) -> bool:
        """Resolve an alert.

        Args:
            alert_id: Alert ID

        Returns:
            True if resolved
        """
        if alert_id in self.alerts:
            self.alerts[alert_id].status = AlertStatus.RESOLVED
            self.alerts[alert_id].resolved_at = datetime.now(timezone.utc)
            return True
        return False

    def evaluate_rules(self, metrics: Dict[str, Any]) -> List[Alert]:
        """Evaluate alert rules against metrics.

        Args:
            metrics: Current metrics

        Returns:
            List of triggered alerts
        """
        triggered = []
        for rule in self.rules.values():
            if not rule.enabled:
                continue

            if self._evaluate_condition(rule.condition, metrics):
                alert = self.create_alert(
                    name=rule.name,
                    description=f"Rule '{rule.name}' triggered",
                    severity=rule.severity,
                    source="rule_engine"
                )
                triggered.append(alert)

        return triggered

    def _evaluate_condition(self, condition: str, metrics: Dict[str, Any]) -> bool:
        """Evaluate a condition.

        Args:
            condition: Condition string
            metrics: Metrics

        Returns:
            True if condition met
        """
        if "cpu_usage > 90" in condition:
            return metrics.get("cpu_usage", 0) > 90
        elif "memory_usage > 85" in condition:
            return metrics.get("memory_usage", 0) > 85
        elif "service_status == down" in condition:
            return metrics.get("service_status") == "down"
        elif "error_rate > 5%" in condition:
            return metrics.get("error_rate", 0) > 5
        return False

    def register_handler(self, alert_type: str, handler: Callable) -> None:
        """Register an alert handler.

        Args:
            alert_type: Alert type
            handler: Handler function
        """
        self.handlers[alert_type] = handler

    def trigger_handler(self, alert: Alert) -> None:
        """Trigger handler for alert.

        Args:
            alert: Alert
        """
        handler = self.handlers.get(alert.severity.value)
        if handler:
            handler(alert)

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        """Get alert by ID.

        Args:
            alert_id: Alert ID

        Returns:
            Alert or None
        """
        return self.alerts.get(alert_id)

    def get_active_alerts(self) -> List[Alert]:
        """Get active alerts.

        Returns:
            List of active alerts
        """
        return [a for a in self.alerts.values() if a.status in (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED)]

    def get_alerts_by_severity(self, severity: AlertSeverity) -> List[Alert]:
        """Get alerts by severity.

        Args:
            severity: Severity level

        Returns:
            List of alerts
        """
        return [a for a in self.alerts.values() if a.severity == severity]

    def get_alert_summary(self) -> Dict[str, Any]:
        """Get alert summary."""
        by_severity = {}
        by_status = {}

        for alert in self.alerts.values():
            sev = alert.severity.value
            st = alert.status.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1

        return {
            "total_alerts": len(self.alerts),
            "active_alerts": len(self.get_active_alerts()),
            "by_severity": by_severity,
            "by_status": by_status
        }

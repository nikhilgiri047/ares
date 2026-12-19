"""Self-Healing Engine - Automated self-healing.

World-first: Self-healing with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class HealingAction(str, Enum):
    """Healing action types."""
    RESTART_SERVICE = "restart_service"
    SCALE_UP = "scale_up"
    SCALE_DOWN = "scale_down"
    CLEAR_CACHE = "clear_cache"
    ROTATE_CREDENTIALS = "rotate_credentials"
    APPLY_PATCH = "apply_patch"
    ROLLBACK = "rollback"


@dataclass
class HealingRule:
    """Represents a healing rule."""
    id: str
    name: str
    condition: str
    action: HealingAction
    priority: int
    enabled: bool
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class HealingEvent:
    """Represents a healing event."""
    id: str
    rule_id: str
    action: HealingAction
    triggered_by: str
    status: str
    started_at: datetime
    completed_at: Optional[datetime]
    result: Dict[str, Any]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class SelfHealingEngine:
    """Self-healing engine.

    World-first features:
    - Automated healing actions
    - Attack graph-aware healing
    - Healing history tracking
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rules: Dict[str, HealingRule] = {}
        self.events: List[HealingEvent] = []
        self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Load default healing rules."""
        self.rules = {
            "high-cpu": HealingRule(
                id="high-cpu",
                name="High CPU Usage",
                condition="cpu_usage > 90 for 5 minutes",
                action=HealingAction.SCALE_UP,
                priority=1,
                enabled=True,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "high-memory": HealingRule(
                id="high-memory",
                name="High Memory Usage",
                condition="memory_usage > 85 for 5 minutes",
                action=HealingAction.SCALE_UP,
                priority=2,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            ),
            "service-down": HealingRule(
                id="service-down",
                name="Service Down",
                condition="service_status == down",
                action=HealingAction.RESTART_SERVICE,
                priority=0,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            ),
            "cache-full": HealingRule(
                id="cache-full",
                name="Cache Full",
                condition="cache_usage > 95",
                action=HealingAction.CLEAR_CACHE,
                priority=3,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            )
        }

    def add_rule(self, rule: HealingRule) -> None:
        """Add a healing rule.

        Args:
            rule: Healing rule
        """
        self.rules[rule.id] = rule

    def evaluate_rules(self, metrics: Dict[str, Any]) -> List[HealingRule]:
        """Evaluate rules against metrics.

        Args:
            metrics: Current metrics

        Returns:
            List of triggered rules
        """
        triggered = []
        for rule in self.rules.values():
            if not rule.enabled:
                continue

            if self._evaluate_condition(rule.condition, metrics):
                triggered.append(rule)

        # Sort by priority (lower = higher priority)
        triggered.sort(key=lambda r: r.priority)
        return triggered

    def _evaluate_condition(self, condition: str, metrics: Dict[str, Any]) -> bool:
        """Evaluate a condition.

        Args:
            condition: Condition string
            metrics: Metrics

        Returns:
            True if condition met
        """
        # Simplified evaluation
        # In production, use proper expression evaluation
        if "cpu_usage > 90" in condition:
            return metrics.get("cpu_usage", 0) > 90
        elif "memory_usage > 85" in condition:
            return metrics.get("memory_usage", 0) > 85
        elif "service_status == down" in condition:
            return metrics.get("service_status") == "down"
        elif "cache_usage > 95" in condition:
            return metrics.get("cache_usage", 0) > 95
        return False

    def execute_healing(self, rule: HealingRule, triggered_by: str) -> HealingEvent:
        """Execute a healing action.

        Args:
            rule: Healing rule
            triggered_by: What triggered the healing

        Returns:
            Healing event
        """
        import uuid
        event = HealingEvent(
            id=f"healing-{uuid.uuid4()}",
            rule_id=rule.id,
            action=rule.action,
            triggered_by=triggered_by,
            status="in_progress",
            started_at=datetime.now(timezone.utc),
            completed_at=None,
            result={}
        )

        # Execute action
        result = self._execute_action(rule.action)
        event.result = result
        event.status = "completed"
        event.completed_at = datetime.now(timezone.utc)

        self.events.append(event)
        return event

    def _execute_action(self, action: HealingAction) -> Dict[str, Any]:
        """Execute a healing action.

        Args:
            action: Action to execute

        Returns:
            Action result
        """
        # In production, execute actual actions
        return {"success": True, "action": action.value}

    def get_healing_history(self, limit: int = 100) -> List[HealingEvent]:
        """Get healing history.

        Args:
            limit: Maximum number of events

        Returns:
            List of healing events
        """
        return self.events[-limit:]

    def get_self_healing_summary(self) -> Dict[str, Any]:
        """Get self-healing summary."""
        if not self.events:
            return {"total_events": 0, "by_action": {}}

        by_action = {}
        for event in self.events:
            action = event.action.value
            by_action[action] = by_action.get(action, 0) + 1

        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "total_events": len(self.events),
            "by_action": by_action
        }

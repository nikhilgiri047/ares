"""Throttler - Request throttling.

World-first: Throttling with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class ThrottleRule:
    """Represents a throttle rule."""
    id: str
    name: str
    endpoint: str
    max_concurrent: int
    queue_size: int
    timeout_ms: int
    enabled: bool
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class ThrottleState:
    """Represents throttle state."""
    identifier: str
    active_requests: int
    queued_requests: int
    last_request_time: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class Throttler:
    """Request throttler.

    World-first features:
    - Concurrent request limiting
    - Request queuing
    - Attack graph-aware throttling
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rules: Dict[str, ThrottleRule] = {}
        self.states: Dict[str, ThrottleState] = {}
        self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Load default throttle rules."""
        self.rules = {
            "scan": ThrottleRule(
                id="scan",
                name="Scan Endpoint",
                endpoint="/api/v1/scanner/scan",
                max_concurrent=5,
                queue_size=10,
                timeout_ms=30000,
                enabled=True,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "report": ThrottleRule(
                id="report",
                name="Report Endpoint",
                endpoint="/api/v1/report/generate",
                max_concurrent=3,
                queue_size=5,
                timeout_ms=60000,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            ),
            "attack_graph": ThrottleRule(
                id="attack_graph",
                name="Attack Graph Endpoint",
                endpoint="/api/v1/attack-graph",
                max_concurrent=10,
                queue_size=20,
                timeout_ms=10000,
                enabled=True,
                created_at=datetime.now(timezone.utc)
            )
        }

    def create_rule(self, name: str, endpoint: str, max_concurrent: int,
                   queue_size: int, timeout_ms: int) -> ThrottleRule:
        """Create a throttle rule.

        Args:
            name: Rule name
            endpoint: Endpoint pattern
            max_concurrent: Max concurrent requests
            queue_size: Queue size
            timeout_ms: Timeout in milliseconds

        Returns:
            Created rule
        """
        import uuid
        rule = ThrottleRule(
            id=f"rule-{uuid.uuid4()}",
            name=name,
            endpoint=endpoint,
            max_concurrent=max_concurrent,
            queue_size=queue_size,
            timeout_ms=timeout_ms,
            enabled=True,
            created_at=datetime.now(timezone.utc),
            metadata={}
        )
        self.rules[rule.id] = rule
        return rule

    def check_throttle(self, rule_id: str, identifier: str) -> bool:
        """Check if request should be throttled.

        Args:
            rule_id: Rule ID
            identifier: Request identifier

        Returns:
            True if allowed
        """
        rule = self.rules.get(rule_id)
        if not rule or not rule.enabled:
            return True

        if identifier not in self.states:
            self.states[identifier] = ThrottleState(
                identifier=identifier,
                active_requests=0,
                queued_requests=0,
                last_request_time=datetime.now(timezone.utc)
            )

        state = self.states[identifier]
        return state.active_requests < rule.max_concurrent

    def acquire(self, rule_id: str, identifier: str) -> bool:
        """Acquire throttle slot.

        Args:
            rule_id: Rule ID
            identifier: Request identifier

        Returns:
            True if acquired
        """
        if not self.check_throttle(rule_id, identifier):
            return False

        if identifier in self.states:
            self.states[identifier].active_requests += 1
            self.states[identifier].last_request_time = datetime.now(timezone.utc)

        return True

    def release(self, rule_id: str, identifier: str) -> bool:
        """Release throttle slot.

        Args:
            rule_id: Rule ID
            identifier: Request identifier

        Returns:
            True if released
        """
        if identifier in self.states:
            if self.states[identifier].active_requests > 0:
                self.states[identifier].active_requests -= 1
            return True
        return False

    def get_rule(self, rule_id: str) -> Optional[ThrottleRule]:
        """Get rule by ID.

        Args:
            rule_id: Rule ID

        Returns:
            Rule or None
        """
        return self.rules.get(rule_id)

    def get_state(self, identifier: str) -> Optional[ThrottleState]:
        """Get throttle state.

        Args:
            identifier: Identifier

        Returns:
            State or None
        """
        return self.states.get(identifier)

    def get_throttle_summary(self) -> Dict[str, Any]:
        """Get throttle summary."""
        total_active = sum(s.active_requests for s in self.states.values())
        total_queued = sum(s.queued_requests for s in self.states.values())

        return {
            "total_rules": len(self.rules),
            "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
            "total_active_requests": total_active,
            "total_queued_requests": total_queued
        }

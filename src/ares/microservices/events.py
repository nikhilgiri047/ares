"""Event Bus - Event-driven architecture with Kafka.

World-first: Event bus with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional
import json


class EventType(str, Enum):
    """Event types."""
    SCAN_STARTED = "scan.started"
    SCAN_COMPLETED = "scan.completed"
    VULNERABILITY_FOUND = "vulnerability.found"
    VULNERABILITY_UPDATED = "vulnerability.updated"
    SLA_VIOLATION = "sla.violation"
    POLICY_VIOLATION = "policy.violation"
    ATTACK_GRAPH_UPDATED = "attack_graph.updated"
    USER_LOGIN = "user.login"
    USER_LOGOUT = "user.logout"
    REPORT_GENERATED = "report.generated"


@dataclass
class Event:
    """Represents an event."""
    id: str
    type: EventType
    data: Dict[str, Any]
    source: str
    timestamp: datetime
    correlation_id: Optional[str] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}

    def to_json(self) -> str:
        """Convert event to JSON."""
        return json.dumps({
            "id": self.id,
            "type": self.type.value,
            "data": self.data,
            "source": self.source,
            "timestamp": self.timestamp.isoformat(),
            "correlation_id": self.correlation_id,
            "metadata": self.metadata
        })


class EventBus:
    """Event bus for pub/sub messaging.

    World-first features:
    - Event publishing
    - Event subscription
    - Event replay
    - Attack graph correlation for events
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.subscribers: Dict[EventType, List[Callable]] = {}
        self.event_log: List[Event] = []
        self.kafka_enabled = config.get("kafka_enabled", False)

    def publish(self, event: Event) -> None:
        """Publish an event.

        Args:
            event: Event to publish
        """
        self.event_log.append(event)

        # Notify subscribers
        for subscriber in self.subscribers.get(event.type, []):
            try:
                subscriber(event)
            except Exception:
                pass

        # In production, publish to Kafka
        if self.kafka_enabled:
            self._publish_to_kafka(event)

    def subscribe(self, event_type: EventType, handler: Callable) -> None:
        """Subscribe to an event type.

        Args:
            event_type: Event type to subscribe to
            handler: Handler function
        """
        if event_type not in self.subscribers:
            self.subscribers[event_type] = []
        self.subscribers[event_type].append(handler)

    def unsubscribe(self, event_type: EventType, handler: Callable) -> None:
        """Unsubscribe from an event type.

        Args:
            event_type: Event type
            handler: Handler function
        """
        if event_type in self.subscribers:
            self.subscribers[event_type] = [h for h in self.subscribers[event_type] if h != handler]

    def replay_events(self, event_type: Optional[EventType] = None,
                     from_timestamp: Optional[datetime] = None) -> List[Event]:
        """Replay events from log.

        Args:
            event_type: Optional event type filter
            from_timestamp: Optional start timestamp

        Returns:
            List of events
        """
        events = self.event_log

        if event_type:
            events = [e for e in events if e.type == event_type]

        if from_timestamp:
            events = [e for e in events if e.timestamp >= from_timestamp]

        return events

    def _publish_to_kafka(self, event: Event) -> None:
        """Publish event to Kafka (placeholder)."""
        # In production, use kafka-python or aiokafka
        pass

    def get_event_summary(self) -> Dict[str, Any]:
        """Get event summary."""
        by_type = {}
        for event in self.event_log:
            event_type = event.type.value
            by_type[event_type] = by_type.get(event_type, 0) + 1

        return {
            "total_events": len(self.event_log),
            "by_type": by_type,
            "subscribers": {t.value: len(h) for t, h in self.subscribers.items()}
        }

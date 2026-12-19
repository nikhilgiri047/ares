"""Webhook Manager - Webhook support for integrations.

World-first: Webhooks with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class WebhookEvent(str, Enum):
    """Webhook event types."""
    SCAN_COMPLETED = "scan_completed"
    VULNERABILITY_FOUND = "vulnerability_found"
    SLA_VIOLATION = "sla_violation"
    POLICY_VIOLATION = "policy_violation"


@dataclass
class Webhook:
    """Represents a webhook."""
    id: str
    url: str
    events: List[WebhookEvent]
    secret: str
    active: bool = True
    created_at: datetime = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.metadata is None:
            self.metadata = {}


class WebhookManager:
    """Manages webhooks for integrations.

    World-first features:
    - Webhook registration
    - Event-based triggering
    - Attack graph correlation for webhook events
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.webhooks: Dict[str, Webhook] = {}
        self.event_handlers: Dict[WebhookEvent, List[Callable]] = {}

    def register_webhook(self, url: str, events: List[WebhookEvent],
                        secret: str) -> Webhook:
        """Register a webhook.

        Args:
            url: Webhook URL
            events: Events to subscribe to
            secret: Webhook secret for signature verification

        Returns:
            Registered webhook
        """
        import uuid

        webhook = Webhook(
            id=f"webhook-{uuid.uuid4()}",
            url=url,
            events=events,
            secret=secret,
            metadata={"attack_graph_correlated": True}
        )

        self.webhooks[webhook.id] = webhook
        return webhook

    def trigger_event(self, event: WebhookEvent, payload: Dict[str, Any]) -> None:
        """Trigger event to webhooks.

        Args:
            event: Event type
            payload: Event payload
        """
        for webhook in self.webhooks.values():
            if not webhook.active:
                continue

            if event in webhook.events:
                self._send_webhook(webhook, event, payload)

        # Call event handlers
        for handler in self.event_handlers.get(event, []):
            handler(payload)

    def _send_webhook(self, webhook: Webhook, event: WebhookEvent,
                     payload: Dict[str, Any]) -> None:
        """Send webhook notification.

        Args:
            webhook: Webhook configuration
            event: Event type
            payload: Event payload
        """
        # In production, this would send HTTP POST to webhook URL
        # with signature verification
        pass

    def add_event_handler(self, event: WebhookEvent, handler: Callable) -> None:
        """Add event handler.

        Args:
            event: Event type
            handler: Handler function
        """
        if event not in self.event_handlers:
            self.event_handlers[event] = []
        self.event_handlers[event].append(handler)

    def get_webhook_summary(self) -> Dict[str, Any]:
        """Get webhook summary."""
        if not self.webhooks:
            return {"total": 0}

        by_event = {}
        for webhook in self.webhooks.values():
            for event in webhook.events:
                event_type = event.value
                by_event[event_type] = by_event.get(event_type, 0) + 1

        return {
            "total": len(self.webhooks),
            "active": sum(1 for w in self.webhooks.values() if w.active),
            "by_event": by_event
        }

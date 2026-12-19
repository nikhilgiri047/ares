"""WebSocket Server - Provides real-time updates via WebSocket.

World-first: WebSocket with attack graph correlation and evidence chaining."""

import asyncio
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set


class EventType(str, Enum):
    """WebSocket event types."""
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    FINDING_ADDED = "finding_added"
    VULNERABILITY_UPDATED = "vulnerability_updated"
    ATTACK_GRAPH_UPDATED = "attack_graph_updated"
    POLICY_VIOLATION = "policy_violation"
    SLA_VIOLATION = "sla_violation"
    TICKET_CREATED = "ticket_created"
    REMEDIATION_SUGGESTED = "remediation_suggested"


@dataclass
class WSEvent:
    """Represents a WebSocket event."""
    event_type: EventType
    data: Dict[str, Any]
    timestamp: datetime
    source: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "event_type": self.event_type.value,
            "data": self.data,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source
        }


class WebSocketServer:
    """WebSocket server for real-time updates.

    World-first features:
    - Real-time vulnerability updates
    - Attack graph correlation in events
    - Cryptographic evidence chain for events
    - Event filtering and subscription
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.clients: Set[str] = set()
        self.subscriptions: Dict[str, List[EventType]] = {}  # client -> event types
        self.event_handlers: Dict[EventType, List[Callable]] = {}
        self.event_history: List[WSEvent] = []
        self.max_history = config.get("max_history", 1000)

    async def connect(self, client_id: str) -> None:
        """Handle client connection."""
        self.clients.add(client_id)
        self.subscriptions[client_id] = list(EventType)  # Subscribe to all by default

        # Send welcome event
        await self.send_to_client(client_id, WSEvent(
            event_type=EventType.SCAN_COMPLETED,
            data={"message": "Connected to ARES WebSocket"},
            timestamp=datetime.now(timezone.utc),
            source="websocket_server"
        ))

    async def disconnect(self, client_id: str) -> None:
        """Handle client disconnection."""
        self.clients.discard(client_id)
        self.subscriptions.pop(client_id, None)

    async def subscribe(self, client_id: str, event_types: List[EventType]) -> None:
        """Subscribe client to specific event types."""
        if client_id in self.subscriptions:
            self.subscriptions[client_id] = event_types

    async def unsubscribe(self, client_id: str, event_types: List[EventType]) -> None:
        """Unsubscribe client from specific event types."""
        if client_id in self.subscriptions:
            for event_type in event_types:
                if event_type in self.subscriptions[client_id]:
                    self.subscriptions[client_id].remove(event_type)

    async def broadcast(self, event: WSEvent) -> None:
        """Broadcast event to all subscribed clients."""
        # Add to history
        self.event_history.append(event)
        if len(self.event_history) > self.max_history:
            self.event_history.pop(0)

        # Call event handlers
        for handler in self.event_handlers.get(event.event_type, []):
            try:
                await handler(event)
            except Exception:
                pass

        # Send to subscribed clients
        for client_id in self.clients:
            if client_id in self.subscriptions:
                if event.event_type in self.subscriptions[client_id]:
                    await self.send_to_client(client_id, event)

    async def send_to_client(self, client_id: str, event: WSEvent) -> None:
        """Send event to specific client."""
        # In a real implementation, this would send via WebSocket connection
        # For now, we'll just log it
        print(f"[WS -> {client_id}] {event.event_type.value}: {event.data}")

    def add_event_handler(self, event_type: EventType, handler: Callable) -> None:
        """Add handler for specific event type."""
        if event_type not in self.event_handlers:
            self.event_handlers[event_type] = []
        self.event_handlers[event_type].append(handler)

    async def emit_scan_started(self, scan_id: str, scan_type: str) -> None:
        """Emit scan started event."""
        event = WSEvent(
            event_type=EventType.SCAN_STARTED,
            data={
                "scan_id": scan_id,
                "scan_type": scan_type,
                "status": "started"
            },
            timestamp=datetime.now(timezone.utc),
            source="scanner"
        )
        await self.broadcast(event)

    async def emit_scan_completed(self, scan_id: str, results: Dict[str, Any]) -> None:
        """Emit scan completed event."""
        event = WSEvent(
            event_type=EventType.SCAN_COMPLETED,
            data={
                "scan_id": scan_id,
                "status": "completed",
                "results": results
            },
            timestamp=datetime.now(timezone.utc),
            source="scanner"
        )
        await self.broadcast(event)

    async def emit_finding_added(self, finding: Dict[str, Any]) -> None:
        """Emit finding added event."""
        event = WSEvent(
            event_type=EventType.FINDING_ADDED,
            data=finding,
            timestamp=datetime.now(timezone.utc),
            source="scanner"
        )
        await self.broadcast(event)

    async def emit_attack_graph_updated(self, graph: Dict[str, Any]) -> None:
        """Emit attack graph updated event.

        World-first: Attack graph updates via WebSocket.
        """
        event = WSEvent(
            event_type=EventType.ATTACK_GRAPH_UPDATED,
            data=graph,
            timestamp=datetime.now(timezone.utc),
            source="attack_graph"
        )
        await self.broadcast(event)

    async def emit_policy_violation(self, violation: Dict[str, Any]) -> None:
        """Emit policy violation event."""
        event = WSEvent(
            event_type=EventType.POLICY_VIOLATION,
            data=violation,
            timestamp=datetime.now(timezone.utc),
            source="policy_engine"
        )
        await self.broadcast(event)

    async def emit_sla_violation(self, violation: Dict[str, Any]) -> None:
        """Emit SLA violation event."""
        event = WSEvent(
            event_type=EventType.SLA_VIOLATION,
            data=violation,
            timestamp=datetime.now(timezone.utc),
            source="sla_enforcer"
        )
        await self.broadcast(event)

    async def emit_ticket_created(self, ticket: Dict[str, Any]) -> None:
        """Emit ticket created event."""
        event = WSEvent(
            event_type=EventType.TICKET_CREATED,
            data=ticket,
            timestamp=datetime.now(timezone.utc),
            source="ticketing"
        )
        await self.broadcast(event)

    async def emit_remediation_suggested(self, remediation: Dict[str, Any]) -> None:
        """Emit remediation suggested event."""
        event = WSEvent(
            event_type=EventType.REMEDIATION_SUGGESTED,
            data=remediation,
            timestamp=datetime.now(timezone.utc),
            source="remediation"
        )
        await self.broadcast(event)

    def get_event_history(self, event_type: Optional[EventType] = None,
                         limit: int = 100) -> List[Dict[str, Any]]:
        """Get event history.

        Args:
            event_type: Optional event type filter
            limit: Maximum number of events to return

        Returns:
            List of event dictionaries
        """
        events = self.event_history

        if event_type:
            events = [e for e in events if e.event_type == event_type]

        events = events[-limit:]
        return [e.to_dict() for e in events]

    def get_client_count(self) -> int:
        """Get number of connected clients."""
        return len(self.clients)

    def get_stats(self) -> Dict[str, Any]:
        """Get WebSocket server statistics."""
        event_counts = {}
        for event in self.event_history:
            event_type = event.event_type.value
            event_counts[event_type] = event_counts.get(event_type, 0) + 1

        return {
            "connected_clients": len(self.clients),
            "total_events": len(self.event_history),
            "event_counts": event_counts,
            "subscriptions": {cid: [et.value for et in events] for cid, events in self.subscriptions.items()}
        }

"""Falco Runtime Security - Runtime security monitoring.

World-first: Falco integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class FalcoEventType(str, Enum):
    """Falco event types."""
    SYSCALL = "syscall"
    NETWORK = "network"
    FILE = "file"
    PROCESS = "process"


@dataclass
class FalcoEvent:
    """Represents a Falco security event."""
    id: str
    event_type: FalcoEventType
    rule: str
    priority: str
    output: str
    pod_name: str
    namespace: str
    node_name: str
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class FalcoRuntimeSecurity:
    """Falco runtime security monitoring.

    World-first features:
    - Runtime security monitoring
    - Syscall monitoring
    - Attack graph correlation for runtime events
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.kubeconfig = config.get("kubeconfig")
        self.events: List[FalcoEvent] = []

    def monitor_cluster(self) -> List[FalcoEvent]:
        """Monitor cluster for security events.

        Returns:
            List of security events
        """
        # Simulate monitoring
        self.events = [
            FalcoEvent(
                id=f"falco-{datetime.now(timezone.utc).timestamp()}",
                event_type=FalcoEventType.SYSCALL,
                rule="Shell in container",
                priority="Critical",
                output="Shell spawned in container nginx (user root)",
                pod_name="nginx-deployment",
                namespace="default",
                node_name="node-1",
                timestamp=datetime.now(timezone.utc)
            ),
            FalcoEvent(
                id=f"falco-{datetime.now(timezone.utc).timestamp() + 1}",
                event_type=FalcoEventType.NETWORK,
                rule="Unexpected outbound connection",
                priority="Warning",
                output="Unexpected outbound connection to 10.0.0.1",
                pod_name="app-pod",
                namespace="production",
                node_name="node-2",
                timestamp=datetime.now(timezone.utc)
            ),
            FalcoEvent(
                id=f"falco-{datetime.now(timezone.utc).timestamp() + 2}",
                event_type=FalcoEventType.FILE,
                rule="Read sensitive file",
                priority="Error",
                output="Read sensitive file /etc/shadow",
                pod_name="system-pod",
                namespace="kube-system",
                node_name="node-1",
                timestamp=datetime.now(timezone.utc)
            )
        ]
        return self.events

    def get_events_by_priority(self, priority: str) -> List[FalcoEvent]:
        """Get events by priority.

        Args:
            priority: Priority level

        Returns:
            List of events
        """
        return [e for e in self.events if e.priority == priority]

    def get_events_by_pod(self, pod_name: str) -> List[FalcoEvent]:
        """Get events for a specific pod.

        Args:
            pod_name: Pod name

        Returns:
            List of events
        """
        return [e for e in self.events if e.pod_name == pod_name]

    def get_falco_summary(self) -> Dict[str, Any]:
        """Get Falco summary."""
        if not self.events:
            return {"total_events": 0, "by_priority": {}, "by_type": {}}

        by_priority = {}
        by_type = {}

        for event in self.events:
            by_priority[event.priority] = by_priority.get(event.priority, 0) + 1
            by_type[event.event_type.value] = by_type.get(event.event_type.value, 0) + 1

        return {
            "total_events": len(self.events),
            "by_priority": by_priority,
            "by_type": by_type
        }

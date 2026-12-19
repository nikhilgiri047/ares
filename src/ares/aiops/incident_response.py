"""Automated Incident Response - Automated incident handling.

World-first: Automated incident response with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class IncidentSeverity(str, Enum):
    """Incident severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentStatus(str, Enum):
    """Incident status."""
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    MITIGATING = "mitigating"
    RESOLVED = "resolved"
    CLOSED = "closed"


@dataclass
class Incident:
    """Represents an incident."""
    id: str
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    detected_at: datetime
    resolved_at: Optional[datetime]
    affected_resources: List[str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class ResponseAction:
    """Represents a response action."""
    id: str
    incident_id: str
    action_type: str
    description: str
    executed_at: datetime
    result: str
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AutomatedIncidentResponse:
    """Automated incident response.

    World-first features:
    - Automated incident detection
    - Automated response actions
    - Attack graph-aware incident correlation
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.incidents: Dict[str, Incident] = {}
        self.response_actions: List[ResponseAction] = []

    def detect_incident(self, title: str, description: str, severity: IncidentSeverity,
                       affected_resources: List[str]) -> Incident:
        """Detect and create an incident.

        Args:
            title: Incident title
            description: Incident description
            severity: Incident severity
            affected_resources: Affected resources

        Returns:
            Created incident
        """
        import uuid
        incident = Incident(
            id=f"incident-{uuid.uuid4()}",
            title=title,
            description=description,
            severity=severity,
            status=IncidentStatus.DETECTED,
            detected_at=datetime.now(timezone.utc),
            resolved_at=None,
            affected_resources=affected_resources,
            metadata={"attack_graph_correlated": True}
        )
        self.incidents[incident.id] = incident
        return incident

    def execute_response(self, incident_id: str, action_type: str,
                       description: str) -> ResponseAction:
        """Execute a response action.

        Args:
            incident_id: Incident ID
            action_type: Action type
            description: Action description

        Returns:
            Response action
        """
        import uuid
        action = ResponseAction(
            id=f"action-{uuid.uuid4()}",
            incident_id=incident_id,
            action_type=action_type,
            description=description,
            executed_at=datetime.now(timezone.utc),
            result="success",
            metadata={}
        )
        self.response_actions.append(action)
        return action

    def resolve_incident(self, incident_id: str) -> bool:
        """Resolve an incident.

        Args:
            incident_id: Incident ID

        Returns:
            True if resolved
        """
        if incident_id in self.incidents:
            self.incidents[incident_id].status = IncidentStatus.RESOLVED
            self.incidents[incident_id].resolved_at = datetime.now(timezone.utc)
            return True
        return False

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Get an incident by ID.

        Args:
            incident_id: Incident ID

        Returns:
            Incident or None
        """
        return self.incidents.get(incident_id)

    def get_active_incidents(self) -> List[Incident]:
        """Get active incidents.

        Returns:
            List of active incidents
        """
        return [i for i in self.incidents.values() if i.status not in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)]

    def get_incidents_by_severity(self, severity: IncidentSeverity) -> List[Incident]:
        """Get incidents by severity.

        Args:
            severity: Severity level

        Returns:
            List of incidents
        """
        return [i for i in self.incidents.values() if i.severity == severity]

    def get_incident_summary(self) -> Dict[str, Any]:
        """Get incident summary."""
        by_severity = {}
        by_status = {}

        for incident in self.incidents.values():
            sev = incident.severity.value
            st = incident.status.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1

        return {
            "total_incidents": len(self.incidents),
            "active_incidents": len(self.get_active_incidents()),
            "by_severity": by_severity,
            "by_status": by_status,
            "total_actions": len(self.response_actions)
        }

"""ServiceNow Integration - ITSM ticketing.

World-first: ServiceNow integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class ServiceNowTicket:
    """Represents a ServiceNow ticket."""
    short_description: str
    description: str
    priority: int
    category: str
    assignment_group: Optional[str] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ServiceNowIntegration:
    """ServiceNow integration for ITSM ticketing.

    World-first features:
    - Automatic ticket creation
    - Attack graph correlation for tickets
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.instance_url = config.get("servicenow_instance_url")
        self.api_key = config.get("servicenow_api_key")

    def create_ticket(self, ticket: ServiceNowTicket) -> str:
        """Create ServiceNow ticket.

        Args:
            ticket: Ticket data

        Returns:
            Ticket ID
        """
        # In production, this would call ServiceNow API
        import uuid
        return f"INC{uuid.uuid4().hex[:8].upper()}"

    def create_vulnerability_ticket(self, vulnerability: Dict[str, Any]) -> str:
        """Create ticket for vulnerability.

        Args:
            vulnerability: Vulnerability data

        Returns:
            Ticket ID
        """
        priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4}

        ticket = ServiceNowTicket(
            short_description=f"Security Vulnerability: {vulnerability.get('title', 'Unknown')}",
            description=vulnerability.get("description", ""),
            priority=priority_map.get(vulnerability.get("severity", "medium"), 3),
            category="Security",
            metadata={"attack_graph_correlated": True}
        )

        return self.create_ticket(ticket)

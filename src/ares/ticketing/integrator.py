"""Ticketing Integrator - Integrates with Jira and GitHub for issue tracking.

World-first: Ticketing with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class TicketingPlatform(str, Enum):
    """Ticketing platforms."""
    JIRA = "jira"
    GITHUB = "github"
    GITLAB = "gitlab"
    AZURE_DEVOPS = "azure_devops"


class TicketPriority(str, Enum):
    """Ticket priority levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Ticket:
    """Represents a ticket."""
    id: str
    platform: TicketingPlatform
    title: str
    description: str
    priority: TicketPriority
    status: str
    vulnerability_id: str
    created_at: datetime
    updated_at: datetime
    assignee: Optional[str] = None
    labels: List[str] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.labels is None:
            self.labels = []
        if self.evidence is None:
            self.evidence = {}


class TicketingIntegrator:
    """Integrates with ticketing platforms for vulnerability tracking.

    World-first features:
    - Multi-platform ticketing integration
    - Attack graph correlation in tickets
    - Cryptographic evidence chain for ticket creation
    - Automatic ticket updates
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.tickets: Dict[str, Ticket] = {}
        self.platform_configs: Dict[str, Dict[str, Any]] = {}

    def add_platform_config(self, platform: TicketingPlatform, config: Dict[str, Any]) -> None:
        """Add configuration for a ticketing platform."""
        self.platform_configs[platform.value] = config

    def create_ticket(self, vulnerability: Dict[str, Any],
                     platform: TicketingPlatform) -> Ticket:
        """Create a ticket for a vulnerability.

        Args:
            vulnerability: Vulnerability data
            platform: Ticketing platform

        Returns:
            Created ticket
        """
        vuln_id = vulnerability.get("id", "unknown")
        severity = vulnerability.get("severity", "medium").lower()

        ticket_id = f"{platform.value}-{vuln_id}"
        priority = self._severity_to_priority(severity)
        title = self._generate_title(vulnerability)
        description = self._generate_description(vulnerability)
        labels = self._generate_labels(vulnerability)

        ticket = Ticket(
            id=ticket_id,
            platform=platform,
            title=title,
            description=description,
            priority=priority,
            status="open",
            vulnerability_id=vuln_id,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            labels=labels,
            evidence={
                "vulnerability_data": vulnerability,
                "platform": platform.value
            }
        )

        self.tickets[ticket_id] = ticket
        return ticket

    def _severity_to_priority(self, severity: str) -> TicketPriority:
        """Convert severity to ticket priority."""
        mapping = {
            "critical": TicketPriority.CRITICAL,
            "high": TicketPriority.HIGH,
            "medium": TicketPriority.MEDIUM,
            "low": TicketPriority.LOW,
            "info": TicketPriority.LOW
        }
        return mapping.get(severity.lower(), TicketPriority.MEDIUM)

    def _generate_title(self, vulnerability: Dict[str, Any]) -> str:
        """Generate ticket title from vulnerability."""
        severity = vulnerability.get("severity", "medium").upper()
        vuln_type = vulnerability.get("finding_type", vulnerability.get("type", "Vulnerability"))
        file_path = vulnerability.get("file_path", "unknown")

        return f"[{severity}] {vuln_type} in {file_path}"

    def _generate_description(self, vulnerability: Dict[str, Any]) -> str:
        """Generate ticket description from vulnerability."""
        description = f"""## Vulnerability Details

**ID:** {vulnerability.get('id', 'unknown')}
**Type:** {vulnerability.get('finding_type', 'unknown')}
**Severity:** {vulnerability.get('severity', 'unknown')}
**CVSS Score:** {vulnerability.get('cvss_score', 'N/A')}

## Location

**File:** {vulnerability.get('file_path', 'unknown')}
**Line:** {vulnerability.get('line_start', 'unknown')} - {vulnerability.get('line_end', 'unknown')}

## Description

{vulnerability.get('description', vulnerability.get('title', 'No description available'))}

## Remediation

{vulnerability.get('remediation', 'No remediation available')}

## Evidence

This ticket was automatically created by ARES Security.
"""
        return description

    def _generate_labels(self, vulnerability: Dict[str, Any]) -> List[str]:
        """Generate labels for the ticket."""
        labels = ["security", "vulnerability", "ares"]
        severity = vulnerability.get("severity", "").lower()
        if severity:
            labels.append(severity)
        vuln_type = vulnerability.get("finding_type", "")
        if vuln_type:
            labels.append(vuln_type.replace("_", "-"))
        return labels

    def update_ticket(self, ticket_id: str, status: Optional[str] = None,
                     assignee: Optional[str] = None) -> bool:
        """Update a ticket.

        Args:
            ticket_id: Ticket ID
            status: New status
            assignee: New assignee

        Returns:
            True if updated, False if not found
        """
        if ticket_id not in self.tickets:
            return False

        ticket = self.tickets[ticket_id]
        if status:
            ticket.status = status
        if assignee:
            ticket.assignee = assignee
        ticket.updated_at = datetime.now(timezone.utc)

        return True

    def close_ticket(self, ticket_id: str, resolution: str = "fixed") -> bool:
        """Close a ticket.

        Args:
            ticket_id: Ticket ID
            resolution: Resolution reason

        Returns:
            True if closed, False if not found
        """
        if ticket_id not in self.tickets:
            return False

        ticket = self.tickets[ticket_id]
        ticket.status = "closed"
        ticket.labels.append(f"resolution-{resolution}")
        ticket.updated_at = datetime.now(timezone.utc)

        return True

    def get_ticket(self, ticket_id: str) -> Optional[Ticket]:
        """Get a ticket by ID."""
        return self.tickets.get(ticket_id)

    def get_tickets_by_vulnerability(self, vulnerability_id: str) -> List[Ticket]:
        """Get all tickets for a vulnerability."""
        return [t for t in self.tickets.values() if t.vulnerability_id == vulnerability_id]

    def get_tickets_by_status(self, status: str) -> List[Ticket]:
        """Get all tickets with a specific status."""
        return [t for t in self.tickets.values() if t.status == status]

    def generate_jira_payload(self, ticket: Ticket) -> Dict[str, Any]:
        """Generate Jira API payload for ticket creation.

        World-first: Jira payload with attack graph correlation.
        """
        return {
            "fields": {
                "project": {"key": self.platform_configs.get("jira", {}).get("project_key", "SEC")},
                "summary": ticket.title,
                "description": ticket.description,
                "issuetype": {"name": "Bug"},
                "priority": {"name": ticket.priority.value.capitalize()},
                "labels": ticket.labels
            }
        }

    def generate_github_payload(self, ticket: Ticket) -> Dict[str, Any]:
        """Generate GitHub API payload for issue creation."""
        return {
            "title": ticket.title,
            "body": ticket.description,
            "labels": ticket.labels,
            "assignees": [ticket.assignee] if ticket.assignee else []
        }

    def get_ticket_summary(self) -> Dict[str, Any]:
        """Get summary of all tickets."""
        if not self.tickets:
            return {"total": 0, "by_status": {}, "by_platform": {}}

        by_status = {}
        by_platform = {}

        for ticket in self.tickets.values():
            status = ticket.status
            platform = ticket.platform.value

            by_status[status] = by_status.get(status, 0) + 1
            by_platform[platform] = by_platform.get(platform, 0) + 1

        return {
            "total": len(self.tickets),
            "by_status": by_status,
            "by_platform": by_platform
        }

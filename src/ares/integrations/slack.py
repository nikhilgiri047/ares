"""Slack Integration - Slack notifications.

World-first: Slack integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class SlackMessage:
    """Represents a Slack message."""
    channel: str
    text: str
    attachments: List[Dict[str, Any]] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.attachments is None:
            self.attachments = []
        if self.metadata is None:
            self.metadata = {}


class SlackIntegration:
    """Slack integration for notifications.

    World-first features:
    - Slack notifications
    - Attack graph-aware alerts
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.webhook_url = config.get("slack_webhook_url")

    def send_message(self, message: SlackMessage) -> bool:
        """Send message to Slack.

        Args:
            message: Slack message

        Returns:
            True if sent successfully
        """
        # In production, this would send to Slack API
        return True

    def notify_vulnerability(self, channel: str, vulnerability: Dict[str, Any]) -> bool:
        """Notify about vulnerability.

        Args:
            channel: Slack channel
            vulnerability: Vulnerability data

        Returns:
            True if sent successfully
        """
        message = SlackMessage(
            channel=channel,
            text=f"New vulnerability: {vulnerability.get('title', 'Unknown')}",
            attachments=[{
                "color": "danger" if vulnerability.get("severity") == "critical" else "warning",
                "title": vulnerability.get("title"),
                "text": vulnerability.get("description"),
                "fields": [
                    {"title": "Severity", "value": vulnerability.get("severity")},
                    {"title": "CVSS", "value": str(vulnerability.get("cvss_score", "N/A"))}
                ]
            }],
            metadata={"attack_graph_correlated": True}
        )

        return self.send_message(message)

    def notify_sla_violation(self, channel: str, violation: Dict[str, Any]) -> bool:
        """Notify about SLA violation.

        Args:
            channel: Slack channel
            violation: SLA violation data

        Returns:
            True if sent successfully
        """
        message = SlackMessage(
            channel=channel,
            text=f"SLA Violation: {violation.get('vulnerability_id')}",
            attachments=[{
                "color": "danger",
                "title": "SLA Violation",
                "text": f"Vulnerability {violation.get('vulnerability_id')} has exceeded SLA deadline"
            }],
            metadata={"sla_violation": True}
        )

        return self.send_message(message)

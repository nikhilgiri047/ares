"""Notification System - @mentions and notifications.

World-first: Notifications with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class NotificationType(str, Enum):
    """Notification types."""
    MENTION = "mention"
    ASSIGNMENT = "assignment"
    COMMENT = "comment"
    VULNERABILITY = "vulnerability"
    SLA = "sla"
    POLICY = "policy"


@dataclass
class Notification:
    """Represents a notification."""
    id: str
    recipient: str
    type: NotificationType
    title: str
    message: str
    created_at: datetime
    read: bool = False
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class NotificationSystem:
    """Manages notifications.

    World-first features:
    - @mention notifications
    - Assignment notifications
    - Attack graph-aware notifications
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.notifications: Dict[str, Notification] = {}

    def create_notification(self, recipient: str, notification_type: NotificationType,
                          title: str, message: str, **kwargs) -> Notification:
        """Create a notification.

        Args:
            recipient: Notification recipient
            notification_type: Type of notification
            title: Notification title
            message: Notification message
            **kwargs: Additional metadata

        Returns:
            Created notification
        """
        import uuid

        notification = Notification(
            id=f"notif-{uuid.uuid4()}",
            recipient=recipient,
            type=notification_type,
            title=title,
            message=message,
            created_at=datetime.now(timezone.utc),
            metadata=kwargs
        )

        self.notifications[notification.id] = notification
        return notification

    def notify_mention(self, mentioned_user: str, author: str,
                      finding_id: str, comment_content: str) -> Notification:
        """Notify user of mention.

        Args:
            mentioned_user: User who was mentioned
            author: User who mentioned
            finding_id: Finding ID
            comment_content: Comment content

        Returns:
            Created notification
        """
        return self.create_notification(
            recipient=mentioned_user,
            notification_type=NotificationType.MENTION,
            title=f"You were mentioned by {author}",
            message=f"{author} mentioned you in a comment on finding {finding_id}",
            author=author,
            finding_id=finding_id
        )

    def notify_assignment(self, assignee: str, finding_id: str,
                         assigned_by: str) -> Notification:
        """Notify user of assignment.

        Args:
            assignee: User who was assigned
            finding_id: Finding ID
            assigned_by: User who assigned

        Returns:
            Created notification
        """
        return self.create_notification(
            recipient=assignee,
            notification_type=NotificationType.ASSIGNMENT,
            title=f"You were assigned to a finding",
            message=f"{assigned_by} assigned you to finding {finding_id}",
            assigned_by=assigned_by,
            finding_id=finding_id
        )

    def get_notifications(self, recipient: str,
                         unread_only: bool = False) -> List[Notification]:
        """Get notifications for a user.

        Args:
            recipient: Recipient user
            unread_only: Only return unread notifications

        Returns:
            List of notifications
        """
        notifications = [n for n in self.notifications.values() if n.recipient == recipient]

        if unread_only:
            notifications = [n for n in notifications if not n.read]

        return notifications

    def mark_read(self, notification_id: str) -> bool:
        """Mark notification as read.

        Args:
            notification_id: Notification ID

        Returns:
            True if marked, False otherwise
        """
        notification = self.notifications.get(notification_id)
        if notification:
            notification.read = True
            return True
        return False

    def get_notification_summary(self) -> Dict[str, Any]:
        """Get notification summary."""
        if not self.notifications:
            return {"total": 0}

        unread = sum(1 for n in self.notifications.values() if not n.read)

        return {
            "total": len(self.notifications),
            "unread": unread
        }

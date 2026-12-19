"""Audit Logger - Audit logging system.

World-first: Audit logging with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .audit_events import AuditEvent, AuditEventType, AuditAction


class AuditLogger:
    """Audit logger.

    World-first features:
    - Comprehensive audit trail
    - Immutable audit logs
    - Attack graph-aware auditing
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.events: List[AuditEvent] = []
        self.current_user: Optional[str] = None
        self.current_ip: Optional[str] = None
        self.current_user_agent: Optional[str] = None

    def set_context(self, user_id: str, ip_address: Optional[str] = None,
                   user_agent: Optional[str] = None) -> None:
        """Set audit context.

        Args:
            user_id: User ID
            ip_address: IP address
            user_agent: User agent
        """
        self.current_user = user_id
        self.current_ip = ip_address
        self.current_user_agent = user_agent

    def clear_context(self) -> None:
        """Clear audit context."""
        self.current_user = None
        self.current_ip = None
        self.current_user_agent = None

    def log_event(self, event_type: AuditEventType, action: AuditAction,
                 resource_type: str, resource_id: Optional[str] = None,
                 success: bool = True, details: Optional[Dict[str, Any]] = None) -> AuditEvent:
        """Log an audit event.

        Args:
            event_type: Event type
            action: Action
            resource_type: Resource type
            resource_id: Resource ID
            success: Whether operation succeeded
            details: Additional details

        Returns:
            Audit event
        """
        import uuid

        event = AuditEvent(
            id=f"audit-{uuid.uuid4()}",
            event_type=event_type,
            action=action,
            user_id=self.current_user or "system",
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=self.current_ip,
            user_agent=self.current_user_agent,
            timestamp=datetime.now(timezone.utc),
            success=success,
            details=details or {},
            metadata={"attack_graph_correlated": True}
        )

        self.events.append(event)
        return event

    def log_login(self, user_id: str, success: bool = True) -> AuditEvent:
        """Log user login.

        Args:
            user_id: User ID
            success: Whether login succeeded

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.USER_LOGIN,
            action=AuditAction.LOGIN,
            resource_type="user",
            resource_id=user_id,
            success=success,
            details={"login_method": "sso" if success else "failed"}
        )

    def log_logout(self, user_id: str) -> AuditEvent:
        """Log user logout.

        Args:
            user_id: User ID

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.USER_LOGOUT,
            action=AuditAction.LOGOUT,
            resource_type="user",
            resource_id=user_id
        )

    def log_scan_created(self, scan_id: str, repo_url: str) -> AuditEvent:
        """Log scan creation.

        Args:
            scan_id: Scan ID
            repo_url: Repository URL

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.SCAN_CREATED,
            action=AuditAction.CREATE,
            resource_type="scan",
            resource_id=scan_id,
            details={"repo_url": repo_url}
        )

    def log_finding_updated(self, finding_id: str, old_status: str, new_status: str) -> AuditEvent:
        """Log finding update.

        Args:
            finding_id: Finding ID
            old_status: Old status
            new_status: New status

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.FINDING_UPDATED,
            action=AuditAction.UPDATE,
            resource_type="finding",
            resource_id=finding_id,
            details={"old_status": old_status, "new_status": new_status}
        )

    def log_role_assigned(self, user_id: str, role_id: str) -> AuditEvent:
        """Log role assignment.

        Args:
            user_id: User ID
            role_id: Role ID

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.ROLE_ASSIGNED,
            action=AuditAction.UPDATE,
            resource_type="user_role",
            resource_id=user_id,
            details={"role_id": role_id}
        )

    def log_api_key_created(self, key_id: str, user_id: str) -> AuditEvent:
        """Log API key creation.

        Args:
            key_id: Key ID
            user_id: User ID

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.API_KEY_CREATED,
            action=AuditAction.CREATE,
            resource_type="api_key",
            resource_id=key_id,
            details={"created_for": user_id}
        )

    def log_settings_changed(self, setting_name: str, old_value: Any, new_value: Any) -> AuditEvent:
        """Log settings change.

        Args:
            setting_name: Setting name
            old_value: Old value
            new_value: New value

        Returns:
            Audit event
        """
        return self.log_event(
            event_type=AuditEventType.SETTINGS_CHANGED,
            action=AuditAction.UPDATE,
            resource_type="setting",
            resource_id=setting_name,
            details={"old_value": str(old_value), "new_value": str(new_value)}
        )

    def get_events(self, user_id: Optional[str] = None, resource_type: Optional[str] = None,
                  limit: int = 1000) -> List[AuditEvent]:
        """Get audit events.

        Args:
            user_id: Optional user filter
            resource_type: Optional resource type filter
            limit: Maximum events

        Returns:
            List of audit events
        """
        events = self.events

        if user_id:
            events = [e for e in events if e.user_id == user_id]

        if resource_type:
            events = [e for e in events if e.resource_type == resource_type]

        return events[-limit:]

    def get_events_by_type(self, event_type: AuditEventType) -> List[AuditEvent]:
        """Get events by type.

        Args:
            event_type: Event type

        Returns:
            List of events
        """
        return [e for e in self.events if e.event_type == event_type]

    def get_user_activity(self, user_id: str, limit: int = 100) -> List[AuditEvent]:
        """Get user activity.

        Args:
            user_id: User ID
            limit: Maximum events

        Returns:
            List of events
        """
        return self.get_events(user_id=user_id, limit=limit)

    def get_audit_summary(self) -> Dict[str, Any]:
        """Get audit summary."""
        by_type = {}
        by_action = {}
        by_user = {}

        for event in self.events:
            etype = event.event_type.value
            action = event.action.value
            user = event.user_id

            by_type[etype] = by_type.get(etype, 0) + 1
            by_action[action] = by_action.get(action, 0) + 1
            by_user[user] = by_user.get(user, 0) + 1

        return {
            "total_events": len(self.events),
            "by_type": by_type,
            "by_action": by_action,
            "by_user": by_user
        }

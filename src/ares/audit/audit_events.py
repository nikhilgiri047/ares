"""Audit Events - Audit event definitions.

World-first: Audit events with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AuditEventType(str, Enum):
    """Audit event types."""
    USER_LOGIN = "user_login"
    USER_LOGOUT = "user_logout"
    USER_CREATED = "user_created"
    USER_DELETED = "user_deleted"
    ROLE_ASSIGNED = "role_assigned"
    ROLE_REVOKED = "role_revoked"
    PERMISSION_GRANTED = "permission_granted"
    PERMISSION_REVOKED = "permission_revoked"
    SCAN_CREATED = "scan_created"
    SCAN_DELETED = "scan_deleted"
    FINDING_VIEWED = "finding_viewed"
    FINDING_UPDATED = "finding_updated"
    REPORT_GENERATED = "report_generated"
    REPORT_EXPORTED = "report_exported"
    API_KEY_CREATED = "api_key_created"
    API_KEY_DELETED = "api_key_deleted"
    SETTINGS_CHANGED = "settings_changed"
    INTEGRATION_ENABLED = "integration_enabled"
    INTEGRATION_DISABLED = "integration_disabled"


class AuditAction(str, Enum):
    """Audit actions."""
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    EXECUTE = "execute"
    LOGIN = "login"
    LOGOUT = "logout"


@dataclass
class AuditEvent:
    """Represents an audit event."""
    id: str
    event_type: AuditEventType
    action: AuditAction
    user_id: str
    resource_type: str
    resource_id: Optional[str]
    ip_address: Optional[str]
    user_agent: Optional[str]
    timestamp: datetime
    success: bool
    details: Dict[str, Any]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}

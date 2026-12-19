"""Request Context - Context for Zero Trust evaluation.

World-first: Request context with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class DeviceStatus(str, Enum):
    """Device status."""
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    UNKNOWN = "unknown"


class LocationRisk(str, Enum):
    """Location risk level."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class DeviceInfo:
    """Device information."""
    device_id: str
    device_type: str
    os: str
    os_version: str
    status: DeviceStatus
    last_seen: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class LocationInfo:
    """Location information."""
    ip_address: str
    country: str
    region: str
    city: str
    risk_level: LocationRisk
    is_vpn: bool
    is_datacenter: bool
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class RequestContext:
    """Request context for Zero Trust evaluation.

    World-first features:
    - Device posture verification
    - Location-based access control
    - Behavioral biometrics
    - Attack graph-aware context
    """
    user_id: str
    session_id: str
    request_id: str
    resource: str
    action: str
    timestamp: datetime
    device: Optional[DeviceInfo] = None
    location: Optional[LocationInfo] = None
    behavior_score: float = 1.0
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)

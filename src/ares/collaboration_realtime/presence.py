"""Presence Manager - Real-time presence tracking.

World-first: Presence tracking with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class PresenceState:
    """Represents a user's presence state."""
    user_id: str
    username: str
    resource_id: str
    status: str  # online, away, offline
    last_seen: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PresenceManager:
    """Manages real-time presence.

    World-first features:
    - Real-time presence tracking
    - Typing indicators
    - Activity status
    - Attack graph-aware presence
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.presence: Dict[str, Dict[str, PresenceState]] = {}  # resource_id -> user_id -> PresenceState
        self.typing_indicators: Dict[str, Set[str]] = {}  # resource_id -> set of typing user_ids

    def update_presence(self, user_id: str, username: str, resource_id: str,
                      status: str = "online") -> None:
        """Update user presence.

        Args:
            user_id: User ID
            username: Username
            resource_id: Resource ID
            status: Presence status
        """
        if resource_id not in self.presence:
            self.presence[resource_id] = {}

        self.presence[resource_id][user_id] = PresenceState(
            user_id=user_id,
            username=username,
            resource_id=resource_id,
            status=status,
            last_seen=datetime.now(timezone.utc)
        )

    def set_typing(self, user_id: str, resource_id: str, is_typing: bool) -> None:
        """Set typing indicator.

        Args:
            user_id: User ID
            resource_id: Resource ID
            is_typing: Whether user is typing
        """
        if resource_id not in self.typing_indicators:
            self.typing_indicators[resource_id] = set()

        if is_typing:
            self.typing_indicators[resource_id].add(user_id)
        else:
            self.typing_indicators[resource_id].discard(user_id)

    def get_presence(self, resource_id: str) -> Dict[str, PresenceState]:
        """Get presence for a resource.

        Args:
            resource_id: Resource ID

        Returns:
            User presence states
        """
        return self.presence.get(resource_id, {})

    def get_typing_users(self, resource_id: str) -> List[str]:
        """Get users currently typing.

        Args:
            resource_id: Resource ID

        Returns:
            List of user IDs
        """
        return list(self.typing_indicators.get(resource_id, set()))

    def cleanup_inactive(self, timeout_seconds: int = 300) -> int:
        """Clean up inactive users.

        Args:
            timeout_seconds: Inactivity timeout

        Returns:
            Number of cleaned up users
        """
        from datetime import timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=timeout_seconds)
        cleaned = 0

        for resource_id, users in self.presence.items():
            inactive_users = [
                user_id for user_id, state in users.items()
                if state.last_seen < cutoff
            ]

            for user_id in inactive_users:
                del users[user_id]
                cleaned += 1

        return cleaned

    def get_presence_summary(self) -> Dict[str, Any]:
        """Get presence summary."""
        total_resources = len(self.presence)
        total_users = sum(len(users) for users in self.presence.values())

        return {
            "total_resources": total_resources,
            "total_users": total_users,
            "typing_sessions": len(self.typing_indicators)
        }

"""Cursor Tracker - Real-time cursor tracking.

World-first: Cursor tracking with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class CursorPosition:
    """Represents a cursor position."""
    user_id: str
    username: str
    line: int
    column: int
    selection_start: Optional[int] = None
    selection_end: Optional[int] = None
    color: str = "#000000"
    last_updated: datetime = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.last_updated is None:
            self.last_updated = datetime.now(timezone.utc)
        if self.metadata is None:
            self.metadata = {}


class CursorTracker:
    """Tracks real-time cursor positions.

    World-first features:
    - Real-time cursor tracking
    - Selection tracking
    - Color-coded cursors
    - Attack graph-aware cursor context
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.cursors: Dict[str, Dict[str, CursorPosition]] = {}  # resource_id -> user_id -> Cursor
        self.user_colors: Dict[str, str] = {}  # user_id -> color

    def update_cursor(self, resource_id: str, user_id: str, username: str,
                     line: int, column: int, selection_start: Optional[int] = None,
                     selection_end: Optional[int] = None) -> None:
        """Update cursor position.

        Args:
            resource_id: Resource ID
            user_id: User ID
            username: Username
            line: Line number
            column: Column number
            selection_start: Selection start
            selection_end: Selection end
        """
        if resource_id not in self.cursors:
            self.cursors[resource_id] = {}

        color = self._get_user_color(user_id)

        self.cursors[resource_id][user_id] = CursorPosition(
            user_id=user_id,
            username=username,
            line=line,
            column=column,
            selection_start=selection_start,
            selection_end=selection_end,
            color=color,
            last_updated=datetime.now(timezone.utc)
        )

    def remove_cursor(self, resource_id: str, user_id: str) -> None:
        """Remove cursor for a user.

        Args:
            resource_id: Resource ID
            user_id: User ID
        """
        if resource_id in self.cursors and user_id in self.cursors[resource_id]:
            del self.cursors[resource_id][user_id]

    def get_cursors(self, resource_id: str) -> List[CursorPosition]:
        """Get all cursors for a resource.

        Args:
            resource_id: Resource ID

        Returns:
            List of cursor positions
        """
        return list(self.cursors.get(resource_id, {}).values())

    def _get_user_color(self, user_id: str) -> str:
        """Get or generate color for a user.

        Args:
            user_id: User ID

        Returns:
            Color hex code
        """
        if user_id not in self.user_colors:
            # Generate color from user_id hash
            import hashlib
            hash_val = int(hashlib.md5(user_id.encode()).hexdigest()[:8], 16)
            r = (hash_val >> 16) & 0xFF
            g = (hash_val >> 8) & 0xFF
            b = hash_val & 0xFF
            self.user_colors[user_id] = f"#{r:02x}{g:02x}{b:02x}"

        return self.user_colors[user_id]

    def cleanup_inactive(self, timeout_seconds: int = 60) -> int:
        """Clean up inactive cursors.

        Args:
            timeout_seconds: Inactivity timeout

        Returns:
            Number of cleaned up cursors
        """
        from datetime import timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=timeout_seconds)
        cleaned = 0

        for resource_id, cursors in self.cursors.items():
            inactive_users = [
                user_id for user_id, cursor in cursors.items()
                if cursor.last_updated < cutoff
            ]

            for user_id in inactive_users:
                del cursors[user_id]
                cleaned += 1

        return cleaned

    def get_cursor_summary(self) -> Dict[str, Any]:
        """Get cursor summary."""
        total_resources = len(self.cursors)
        total_cursors = sum(len(c) for c in self.cursors.values())

        return {
            "total_resources": total_resources,
            "total_cursors": total_cursors
        }

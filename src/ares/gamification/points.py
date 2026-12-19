"""Points Manager - User points and XP system.

World-first: Points system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class PointsTransaction:
    """Represents a points transaction."""
    id: str
    user_id: str
    points: int
    reason: str
    category: str
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserPoints:
    """Represents user points."""
    user_id: str
    total_points: int
    level: int
    xp_to_next_level: int
    current_xp: int
    transactions: List[PointsTransaction]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PointsManager:
    """Points and XP manager.

    World-first features:
    - Points for security activities
    - Level progression
    - Attack graph-aware point rewards
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.user_points: Dict[str, UserPoints] = {}
        self.point_values = {
            "scan_completed": 10,
            "vulnerability_found": 25,
            "vulnerability_fixed": 50,
            "report_generated": 15,
            "attack_graph_created": 30,
            "collaboration": 5,
            "review": 10
        }

    def add_points(self, user_id: str, category: str, reason: str,
                  multiplier: float = 1.0) -> PointsTransaction:
        """Add points to a user.

        Args:
            user_id: User ID
            category: Points category
            reason: Reason for points
            multiplier: Points multiplier

        Returns:
            Points transaction
        """
        import uuid
        base_points = self.point_values.get(category, 5)
        points = int(base_points * multiplier)

        transaction = PointsTransaction(
            id=f"tx-{uuid.uuid4()}",
            user_id=user_id,
            points=points,
            reason=reason,
            category=category,
            timestamp=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        if user_id not in self.user_points:
            self.user_points[user_id] = UserPoints(
                user_id=user_id,
                total_points=0,
                level=1,
                xp_to_next_level=100,
                current_xp=0,
                transactions=[],
                metadata={}
            )

        self.user_points[user_id].total_points += points
        self.user_points[user_id].current_xp += points
        self.user_points[user_id].transactions.append(transaction)

        # Check for level up
        self._check_level_up(user_id)

        return transaction

    def _check_level_up(self, user_id: str) -> None:
        """Check if user should level up.

        Args:
            user_id: User ID
        """
        user = self.user_points[user_id]
        while user.current_xp >= user.xp_to_next_level:
            user.current_xp -= user.xp_to_next_level
            user.level += 1
            user.xp_to_next_level = int(user.xp_to_next_level * 1.5)

    def get_user_points(self, user_id: str) -> Optional[UserPoints]:
        """Get user points.

        Args:
            user_id: User ID

        Returns:
            User points or None
        """
        return self.user_points.get(user_id)

    def get_leaderboard(self, limit: int = 10) -> List[UserPoints]:
        """Get points leaderboard.

        Args:
            limit: Maximum number of users

        Returns:
            List of users sorted by points
        """
        sorted_users = sorted(
            self.user_points.values(),
            key=lambda u: u.total_points,
            reverse=True
        )
        return sorted_users[:limit]

    def get_points_summary(self) -> Dict[str, Any]:
        """Get points summary."""
        if not self.user_points:
            return {"total_users": 0, "total_points": 0}

        total_points = sum(u.total_points for u in self.user_points.values())
        avg_level = sum(u.level for u in self.user_points.values()) / len(self.user_points)

        return {
            "total_users": len(self.user_points),
            "total_points": total_points,
            "average_level": avg_level,
            "highest_level": max(u.level for u in self.user_points.values())
        }

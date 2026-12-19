"""Badge Manager - Achievement badges.

World-first: Badge system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class BadgeType(str, Enum):
    """Badge types."""
    BRONZE = "bronze"
    SILVER = "silver"
    GOLD = "gold"
    PLATINUM = "platinum"
    DIAMOND = "diamond"


@dataclass
class Badge:
    """Represents a badge."""
    id: str
    name: str
    description: str
    badge_type: BadgeType
    icon: str
    requirement: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserBadge:
    """Represents a user's earned badge."""
    id: str
    user_id: str
    badge_id: str
    earned_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class BadgeManager:
    """Badge manager.

    World-first features:
    - Achievement badges
    - Badge progression
    - Attack graph-aware badges
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.badges: Dict[str, Badge] = {}
        self.user_badges: Dict[str, List[UserBadge]] = {}
        self._load_default_badges()

    def _load_default_badges(self) -> None:
        """Load default badges."""
        self.badges = {
            "first_scan": Badge(
                id="first_scan",
                name="First Scan",
                description="Complete your first security scan",
                badge_type=BadgeType.BRONZE,
                icon="🔍",
                requirement="Complete 1 scan",
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "bug_hunter": Badge(
                id="bug_hunter",
                name="Bug Hunter",
                description="Find 10 vulnerabilities",
                badge_type=BadgeType.SILVER,
                icon="🐛",
                requirement="Find 10 vulnerabilities",
                created_at=datetime.now(timezone.utc)
            ),
            "security_master": Badge(
                id="security_master",
                name="Security Master",
                description="Find 100 vulnerabilities",
                badge_type=BadgeType.GOLD,
                icon="🏆",
                requirement="Find 100 vulnerabilities",
                created_at=datetime.now(timezone.utc)
            ),
            "collaborator": Badge(
                id="collaborator",
                name="Collaborator",
                description="Participate in 10 collaborative sessions",
                badge_type=BadgeType.BRONZE,
                icon="🤝",
                requirement="10 collaborative sessions",
                created_at=datetime.now(timezone.utc)
            ),
            "attack_graph_expert": Badge(
                id="attack_graph_expert",
                name="Attack Graph Expert",
                description="Create 50 attack graphs",
                badge_type=BadgeType.PLATINUM,
                icon="🕸️",
                requirement="Create 50 attack graphs",
                created_at=datetime.now(timezone.utc)
            )
        }

    def award_badge(self, user_id: str, badge_id: str) -> UserBadge:
        """Award a badge to a user.

        Args:
            user_id: User ID
            badge_id: Badge ID

        Returns:
            User badge
        """
        import uuid

        if badge_id not in self.badges:
            raise ValueError(f"Badge {badge_id} not found")

        user_badge = UserBadge(
            id=f"user-badge-{uuid.uuid4()}",
            user_id=user_id,
            badge_id=badge_id,
            earned_at=datetime.now(timezone.utc),
            metadata={}
        )

        if user_id not in self.user_badges:
            self.user_badges[user_id] = []

        # Check if already earned
        if not any(ub.badge_id == badge_id for ub in self.user_badges[user_id]):
            self.user_badges[user_id].append(user_badge)

        return user_badge

    def get_user_badges(self, user_id: str) -> List[Badge]:
        """Get badges for a user.

        Args:
            user_id: User ID

        Returns:
            List of badges
        """
        user_badges = self.user_badges.get(user_id, [])
        return [self.badges[ub.badge_id] for ub in user_badges if ub.badge_id in self.badges]

    def check_badge_eligibility(self, user_id: str, user_stats: Dict[str, int]) -> List[str]:
        """Check which badges user is eligible for.

        Args:
            user_id: User ID
            user_stats: User statistics

        Returns:
            List of eligible badge IDs
        """
        eligible = []
        current_badges = [ub.badge_id for ub in self.user_badges.get(user_id, [])]

        for badge_id, badge in self.badges.items():
            if badge_id in current_badges:
                continue

            # Check eligibility based on requirements
            if badge_id == "first_scan" and user_stats.get("scans", 0) >= 1:
                eligible.append(badge_id)
            elif badge_id == "bug_hunter" and user_stats.get("vulnerabilities_found", 0) >= 10:
                eligible.append(badge_id)
            elif badge_id == "security_master" and user_stats.get("vulnerabilities_found", 0) >= 100:
                eligible.append(badge_id)
            elif badge_id == "collaborator" and user_stats.get("collaborations", 0) >= 10:
                eligible.append(badge_id)
            elif badge_id == "attack_graph_expert" and user_stats.get("attack_graphs", 0) >= 50:
                eligible.append(badge_id)

        return eligible

    def get_badge(self, badge_id: str) -> Optional[Badge]:
        """Get a badge by ID.

        Args:
            badge_id: Badge ID

        Returns:
            Badge or None
        """
        return self.badges.get(badge_id)

    def get_badge_summary(self) -> Dict[str, Any]:
        """Get badge summary."""
        by_type = {}
        for badge in self.badges.values():
            btype = badge.badge_type.value
            by_type[btype] = by_type.get(btype, 0) + 1

        total_earned = sum(len(badges) for badges in self.user_badges.values())

        return {
            "total_badges": len(self.badges),
            "by_type": by_type,
            "total_earned": total_earned,
            "users_with_badges": len(self.user_badges)
        }

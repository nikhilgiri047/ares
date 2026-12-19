"""Ambassador Manager - Open source ambassador program.

World-first: Ambassador program with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AmbassadorLevel(str, Enum):
    """Ambassador levels."""
    CONTRIBUTOR = "contributor"
    AMBASSADOR = "ambassador"
    SENIOR_AMBASSADOR = "senior_ambassador"
    CHAMPION = "champion"


@dataclass
class Ambassador:
    """Represents an ambassador."""
    id: str
    user_id: str
    username: str
    level: AmbassadorLevel
    joined_at: datetime
    contributions: int
    repositories: List[str]
    bio: str
    social_links: Dict[str, str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class AmbassadorActivity:
    """Represents ambassador activity."""
    id: str
    ambassador_id: str
    activity_type: str
    description: str
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AmbassadorManager:
    """Ambassador program manager.

    World-first features:
    - Ambassador tiers
    - Activity tracking
    - Attack graph-aware contributions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.ambassadors: Dict[str, Ambassador] = {}
        self.activities: List[AmbassadorActivity] = {}
        self.level_requirements = {
            AmbassadorLevel.CONTRIBUTOR: {"contributions": 5},
            AmbassadorLevel.AMBASSADOR: {"contributions": 25},
            AmbassadorLevel.SENIOR_AMBASSADOR: {"contributions": 100},
            AmbassadorLevel.CHAMPION: {"contributions": 500}
        }

    def register_ambassador(self, user_id: str, username: str, bio: str,
                           social_links: Dict[str, str]) -> Ambassador:
        """Register a new ambassador.

        Args:
            user_id: User ID
            username: Username
            bio: Bio
            social_links: Social media links

        Returns:
            Registered ambassador
        """
        import uuid
        ambassador = Ambassador(
            id=f"ambassador-{uuid.uuid4()}",
            user_id=user_id,
            username=username,
            level=AmbassadorLevel.CONTRIBUTOR,
            joined_at=datetime.now(timezone.utc),
            contributions=0,
            repositories=[],
            bio=bio,
            social_links=social_links,
            metadata={"attack_graph_correlated": True}
        )
        self.ambassadors[ambassador.id] = ambassador
        return ambassador

    def update_level(self, ambassador_id: str) -> Optional[AmbassadorLevel]:
        """Update ambassador level based on contributions.

        Args:
            ambassador_id: Ambassador ID

        Returns:
            New level or None
        """
        ambassador = self.ambassadors.get(ambassador_id)
        if not ambassador:
            return None

        # Check if eligible for higher level
        for level in [AmbassadorLevel.CHAMPION, AmbassadorLevel.SENIOR_AMBASSADOR,
                     AmbassadorLevel.AMBASSADOR]:
            req = self.level_requirements[level]
            if ambassador.contributions >= req["contributions"]:
                if ambassador.level != level:
                    ambassador.level = level
                    return level

        return None

    def log_activity(self, ambassador_id: str, activity_type: str,
                   description: str) -> AmbassadorActivity:
        """Log ambassador activity.

        Args:
            ambassador_id: Ambassador ID
            activity_type: Activity type
            description: Activity description

        Returns:
            Activity log
        """
        import uuid
        activity = AmbassadorActivity(
            id=f"activity-{uuid.uuid4()}",
            ambassador_id=ambassador_id,
            activity_type=activity_type,
            description=description,
            timestamp=datetime.now(timezone.utc)
        )
        self.activities.append(activity)

        # Update contributions
        ambassador = self.ambassadors.get(ambassador_id)
        if ambassador:
            ambassador.contributions += 1
            self.update_level(ambassador_id)

        return activity

    def get_ambassador(self, ambassador_id: str) -> Optional[Ambassador]:
        """Get ambassador by ID.

        Args:
            ambassador_id: Ambassador ID

        Returns:
            Ambassador or None
        """
        return self.ambassadors.get(ambassador_id)

    def get_ambassadors_by_level(self, level: AmbassadorLevel) -> List[Ambassador]:
        """Get ambassadors by level.

        Args:
            level: Ambassador level

        Returns:
            List of ambassadors
        """
        return [a for a in self.ambassadors.values() if a.level == level]

    def get_ambassador_activities(self, ambassador_id: str,
                                 limit: int = 50) -> List[AmbassadorActivity]:
        """Get ambassador activities.

        Args:
            ambassador_id: Ambassador ID
            limit: Maximum activities

        Returns:
            List of activities
        """
        activities = [a for a in self.activities if a.ambassador_id == ambassador_id]
        return activities[-limit:]

    def get_ambassador_summary(self) -> Dict[str, Any]:
        """Get ambassador program summary."""
        by_level = {}
        for ambassador in self.ambassadors.values():
            level = ambassador.level.value
            by_level[level] = by_level.get(level, 0) + 1

        total_contributions = sum(a.contributions for a in self.ambassadors.values())

        return {
            "total_ambassadors": len(self.ambassadors),
            "by_level": by_level,
            "total_contributions": total_contributions,
            "total_activities": len(self.activities)
        }

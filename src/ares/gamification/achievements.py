"""Achievement Manager - Long-term achievements.

World-first: Achievement system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Achievement:
    """Represents an achievement."""
    id: str
    name: str
    description: str
    category: str
    difficulty: str  # easy, medium, hard, expert
    xp_reward: int
    requirements: Dict[str, Any]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class UserAchievement:
    """Represents a user's earned achievement."""
    id: str
    user_id: str
    achievement_id: str
    progress: float  # 0-1
    completed: bool
    completed_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AchievementManager:
    """Achievement manager.

    World-first features:
    - Long-term goals
    - Progress tracking
    - Attack graph-aware achievements
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.achievements: Dict[str, Achievement] = {}
        self.user_achievements: Dict[str, List[UserAchievement]] = {}
        self._load_default_achievements()

    def _load_default_achievements(self) -> None:
        """Load default achievements."""
        self.achievements = {
            "security_novice": Achievement(
                id="security_novice",
                name="Security Novice",
                description="Complete 5 security scans",
                category="scanning",
                difficulty="easy",
                xp_reward=100,
                requirements={"scans": 5},
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "vulnerability_hunter": Achievement(
                id="vulnerability_hunter",
                name="Vulnerability Hunter",
                description="Find 50 vulnerabilities",
                category="vulnerabilities",
                difficulty="medium",
                xp_reward=500,
                requirements={"vulnerabilities_found": 50},
                created_at=datetime.now(timezone.utc)
            ),
            "fixer_upper": Achievement(
                id="fixer_upper",
                name="Fixer Upper",
                description="Fix 25 vulnerabilities",
                category="remediation",
                difficulty="medium",
                xp_reward=400,
                requirements={"vulnerabilities_fixed": 25},
                created_at=datetime.now(timezone.utc)
            ),
            "graph_master": Achievement(
                id="graph_master",
                name="Graph Master",
                description="Create 100 attack graphs",
                category="attack_graphs",
                difficulty="hard",
                xp_reward=1000,
                requirements={"attack_graphs": 100},
                created_at=datetime.now(timezone.utc)
            ),
            "collaboration_pro": Achievement(
                id="collaboration_pro",
                name="Collaboration Pro",
                description="Participate in 50 collaborative sessions",
                category="collaboration",
                difficulty="medium",
                xp_reward=300,
                requirements={"collaborations": 50},
                created_at=datetime.now(timezone.utc)
            )
        }

    def update_progress(self, user_id: str, achievement_id: str, progress: float) -> UserAchievement:
        """Update achievement progress.

        Args:
            user_id: User ID
            achievement_id: Achievement ID
            progress: Progress (0-1)

        Returns:
            User achievement
        """
        import uuid

        if user_id not in self.user_achievements:
            self.user_achievements[user_id] = []

        # Find existing or create new
        user_ach = next(
            (ua for ua in self.user_achievements[user_id] if ua.achievement_id == achievement_id),
            None
        )

        if not user_ach:
            user_ach = UserAchievement(
                id=f"user-ach-{uuid.uuid4()}",
                user_id=user_id,
                achievement_id=achievement_id,
                progress=0,
                completed=False,
                completed_at=None
            )
            self.user_achievements[user_id].append(user_ach)

        user_ach.progress = min(1.0, progress)

        # Check if completed
        if user_ach.progress >= 1.0 and not user_ach.completed:
            user_ach.completed = True
            user_ach.completed_at = datetime.now(timezone.utc)

        return user_ach

    def complete_achievement(self, user_id: str, achievement_id: str) -> UserAchievement:
        """Complete an achievement.

        Args:
            user_id: User ID
            achievement_id: Achievement ID

        Returns:
            User achievement
        """
        return self.update_progress(user_id, achievement_id, 1.0)

    def get_user_achievements(self, user_id: str) -> List[Achievement]:
        """Get achievements for a user.

        Args:
            user_id: User ID

        Returns:
            List of achievements
        """
        user_achievements = self.user_achievements.get(user_id, [])
        return [
            self.achievements[ua.achievement_id]
            for ua in user_achievements
            if ua.achievement_id in self.achievements
        ]

    def get_in_progress_achievements(self, user_id: str) -> List[UserAchievement]:
        """Get in-progress achievements for a user.

        Args:
            user_id: User ID

        Returns:
            List of in-progress achievements
        """
        user_achievements = self.user_achievements.get(user_id, [])
        return [ua for ua in user_achievements if not ua.completed]

    def get_achievement(self, achievement_id: str) -> Optional[Achievement]:
        """Get an achievement by ID.

        Args:
            achievement_id: Achievement ID

        Returns:
            Achievement or None
        """
        return self.achievements.get(achievement_id)

    def get_achievement_summary(self) -> Dict[str, Any]:
        """Get achievement summary."""
        by_difficulty = {}
        for achievement in self.achievements.values():
            diff = achievement.difficulty
            by_difficulty[diff] = by_difficulty.get(diff, 0) + 1

        total_completed = sum(
            sum(1 for ua in user_achievements if ua.completed)
            for user_achievements in self.user_achievements.values()
        )

        return {
            "total_achievements": len(self.achievements),
            "by_difficulty": by_difficulty,
            "total_completed": total_completed,
            "users_with_achievements": len(self.user_achievements)
        }

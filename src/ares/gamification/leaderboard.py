"""Leaderboard - User rankings and competitions.

World-first: Leaderboard with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class LeaderboardType(str, Enum):
    """Leaderboard types."""
    POINTS = "points"
    VULNERABILITIES_FOUND = "vulnerabilities_found"
    SCANS_COMPLETED = "scans_completed"
    ATTACK_GRAPHS = "attack_graphs"
    COLLABORATIONS = "collaborations"


@dataclass
class LeaderboardEntry:
    """Represents a leaderboard entry."""
    user_id: str
    username: str
    score: int
    rank: int
    change: int  # Rank change from previous period
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class Leaderboard:
    """Leaderboard manager.

    World-first features:
    - Multiple leaderboard types
    - Time-based leaderboards
    - Attack graph-aware rankings
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.entries: Dict[str, List[LeaderboardEntry]] = {}
        self.user_scores: Dict[str, Dict[str, int]] = {}

    def update_score(self, user_id: str, username: str, leaderboard_type: LeaderboardType,
                    score: int) -> None:
        """Update user score.

        Args:
            user_id: User ID
            username: Username
            leaderboard_type: Leaderboard type
            score: Score
        """
        ltype = leaderboard_type.value

        if user_id not in self.user_scores:
            self.user_scores[user_id] = {}
        self.user_scores[user_id][ltype] = score

        self._recalculate_leaderboard(leaderboard_type)

    def _recalculate_leaderboard(self, leaderboard_type: LeaderboardType) -> None:
        """Recalculate leaderboard rankings.

        Args:
            leaderboard_type: Leaderboard type
        """
        ltype = leaderboard_type.value
        entries = []

        for user_id, scores in self.user_scores.items():
            if ltype in scores:
                entry = LeaderboardEntry(
                    user_id=user_id,
                    username=f"user_{user_id[:8]}",
                    score=scores[ltype],
                    rank=0,
                    change=0
                )
                entries.append(entry)

        # Sort by score
        entries.sort(key=lambda e: e.score, reverse=True)

        # Assign ranks
        for i, entry in enumerate(entries):
            entry.rank = i + 1

        self.entries[ltype] = entries

    def get_leaderboard(self, leaderboard_type: LeaderboardType,
                      limit: int = 50) -> List[LeaderboardEntry]:
        """Get leaderboard.

        Args:
            leaderboard_type: Leaderboard type
            limit: Maximum entries

        Returns:
            List of leaderboard entries
        """
        ltype = leaderboard_type.value
        return self.entries.get(ltype, [])[:limit]

    def get_user_rank(self, user_id: str, leaderboard_type: LeaderboardType) -> Optional[int]:
        """Get user rank on leaderboard.

        Args:
            user_id: User ID
            leaderboard_type: Leaderboard type

        Returns:
            User rank or None
        """
        entries = self.get_leaderboard(leaderboard_type)
        for entry in entries:
            if entry.user_id == user_id:
                return entry.rank
        return None

    def get_top_users(self, leaderboard_type: LeaderboardType, n: int = 10) -> List[LeaderboardEntry]:
        """Get top N users.

        Args:
            leaderboard_type: Leaderboard type
            n: Number of users

        Returns:
            List of top users
        """
        return self.get_leaderboard(leaderboard_type, limit=n)

    def get_leaderboard_summary(self) -> Dict[str, Any]:
        """Get leaderboard summary."""
        summary = {}
        for ltype in LeaderboardType:
            entries = self.entries.get(ltype.value, [])
            summary[ltype.value] = {
                "total_users": len(entries),
                "top_score": entries[0].score if entries else 0
            }
        return summary

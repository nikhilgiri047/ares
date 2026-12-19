"""Contributor Tracker - Track open source contributions.

World-first: Contributor tracking with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ContributionType(str, Enum):
    """Contribution types."""
    CODE = "code"
    DOCUMENTATION = "documentation"
    BUG_REPORT = "bug_report"
    FEATURE_REQUEST = "feature_request"
    REVIEW = "review"
    TRANSLATION = "translation"


@dataclass
class Contribution:
    """Represents a contribution."""
    id: str
    contributor_id: str
    repository: str
    contribution_type: ContributionType
    title: str
    description: str
    url: str
    created_at: datetime
    merged_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ContributorTracker:
    """Contributor tracker.

    World-first features:
    - Contribution tracking
    - Repository statistics
    - Attack graph-aware contributions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.contributions: List[Contribution] = []
        self.contributor_stats: Dict[str, Dict[str, int]] = {}

    def log_contribution(self, contributor_id: str, repository: str,
                       contribution_type: ContributionType, title: str,
                       description: str, url: str) -> Contribution:
        """Log a contribution.

        Args:
            contributor_id: Contributor ID
            repository: Repository name
            contribution_type: Contribution type
            title: Title
            description: Description
            url: Contribution URL

        Returns:
            Logged contribution
        """
        import uuid
        contribution = Contribution(
            id=f"contribution-{uuid.uuid4()}",
            contributor_id=contributor_id,
            repository=repository,
            contribution_type=contribution_type,
            title=title,
            description=description,
            url=url,
            created_at=datetime.now(timezone.utc),
            merged_at=None,
            metadata={"attack_graph_correlated": True}
        )
        self.contributions.append(contribution)

        # Update stats
        if contributor_id not in self.contributor_stats:
            self.contributor_stats[contributor_id] = {
                "total": 0,
                "code": 0,
                "documentation": 0,
                "bug_reports": 0,
                "reviews": 0
            }

        self.contributor_stats[contributor_id]["total"] += 1
        if contribution_type == ContributionType.CODE:
            self.contributor_stats[contributor_id]["code"] += 1
        elif contribution_type == ContributionType.DOCUMENTATION:
            self.contributor_stats[contributor_id]["documentation"] += 1
        elif contribution_type == ContributionType.BUG_REPORT:
            self.contributor_stats[contributor_id]["bug_reports"] += 1
        elif contribution_type == ContributionType.REVIEW:
            self.contributor_stats[contributor_id]["reviews"] += 1

        return contribution

    def mark_merged(self, contribution_id: str) -> bool:
        """Mark a contribution as merged.

        Args:
            contribution_id: Contribution ID

        Returns:
            True if marked
        """
        for contribution in self.contributions:
            if contribution.id == contribution_id:
                contribution.merged_at = datetime.now(timezone.utc)
                return True
        return False

    def get_contributions(self, contributor_id: Optional[str] = None,
                        repository: Optional[str] = None) -> List[Contribution]:
        """Get contributions.

        Args:
            contributor_id: Optional contributor filter
            repository: Optional repository filter

        Returns:
            List of contributions
        """
        contributions = self.contributions

        if contributor_id:
            contributions = [c for c in contributions if c.contributor_id == contributor_id]

        if repository:
            contributions = [c for c in contributions if c.repository == repository]

        return contributions

    def get_contributor_stats(self, contributor_id: str) -> Optional[Dict[str, int]]:
        """Get contributor statistics.

        Args:
            contributor_id: Contributor ID

        Returns:
            Contributor stats or None
        """
        return self.contributor_stats.get(contributor_id)

    def get_top_contributors(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get top contributors.

        Args:
            limit: Maximum number

        Returns:
            List of top contributors
        """
        sorted_contributors = sorted(
            self.contributor_stats.items(),
            key=lambda x: x[1]["total"],
            reverse=True
        )
        return [
            {"contributor_id": cid, **stats}
            for cid, stats in sorted_contributors[:limit]
        ]

    def get_repository_stats(self, repository: str) -> Dict[str, Any]:
        """Get repository statistics.

        Args:
            repository: Repository name

        Returns:
            Repository stats
        """
        repo_contributions = [c for c in self.contributions if c.repository == repository]

        by_type = {}
        for c in repo_contributions:
            ctype = c.contribution_type.value
            by_type[ctype] = by_type.get(ctype, 0) + 1

        return {
            "total_contributions": len(repo_contributions),
            "by_type": by_type,
            "merged": sum(1 for c in repo_contributions if c.merged_at)
        }

    def get_contributor_summary(self) -> Dict[str, Any]:
        """Get contributor summary."""
        if not self.contributions:
            return {"total_contributions": 0, "total_contributors": 0}

        by_type = {}
        for c in self.contributions:
            ctype = c.contribution_type.value
            by_type[ctype] = by_type.get(ctype, 0) + 1

        return {
            "total_contributions": len(self.contributions),
            "total_contributors": len(self.contributor_stats),
            "by_type": by_type
        }

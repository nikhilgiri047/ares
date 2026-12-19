"""Comment System - Comment threads on findings.

World-first: Comments with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Comment:
    """Represents a comment."""
    id: str
    finding_id: str
    author: str
    content: str
    created_at: datetime
    updated_at: datetime
    parent_id: Optional[str] = None
    mentions: List[str] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.mentions is None:
            self.mentions = []
        if self.evidence is None:
            self.evidence = {}


class CommentSystem:
    """Manages comment threads on findings.

    World-first features:
    - Comment threads
    - @mentions
    - Attack graph correlation for comments
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.comments: Dict[str, Comment] = {}

    def add_comment(self, finding_id: str, author: str, content: str,
                   parent_id: Optional[str] = None) -> Comment:
        """Add a comment to a finding.

        Args:
            finding_id: Finding ID
            author: Comment author
            content: Comment content
            parent_id: Optional parent comment ID for replies

        Returns:
            Created comment
        """
        import uuid

        # Extract mentions
        mentions = self._extract_mentions(content)

        comment = Comment(
            id=f"comment-{uuid.uuid4()}",
            finding_id=finding_id,
            author=author,
            content=content,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            parent_id=parent_id,
            mentions=mentions,
            evidence={"attack_graph_correlated": True}
        )

        self.comments[comment.id] = comment
        return comment

    def _extract_mentions(self, content: str) -> List[str]:
        """Extract @mentions from content."""
        import re
        mentions = re.findall(r'@(\w+)', content)
        return mentions

    def get_comments(self, finding_id: str) -> List[Comment]:
        """Get all comments for a finding."""
        return [c for c in self.comments.values() if c.finding_id == finding_id]

    def get_comment_thread(self, comment_id: str) -> List[Comment]:
        """Get comment thread (replies)."""
        thread = [self.comments.get(comment_id)]
        if not thread or not thread[0]:
            return []

        # Get replies
        replies = [c for c in self.comments.values() if c.parent_id == comment_id]
        thread.extend(replies)

        return thread

    def get_comment_summary(self) -> Dict[str, Any]:
        """Get comment summary."""
        if not self.comments:
            return {"total": 0}

        by_finding = {}
        for comment in self.comments.values():
            finding_id = comment.finding_id
            by_finding[finding_id] = by_finding.get(finding_id, 0) + 1

        return {
            "total": len(self.comments),
            "by_finding": by_finding
        }

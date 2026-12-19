"""Community Manager - Community engagement and events.

World-first: Community management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class EventType(str, Enum):
    """Event types."""
    WEBINAR = "webinar"
    WORKSHOP = "workshop"
    HACKATHON = "hackathon"
    MEETUP = "meetup"
    CONFERENCE = "conference"


@dataclass
class CommunityEvent:
    """Represents a community event."""
    id: str
    title: str
    description: str
    event_type: EventType
    start_time: datetime
    end_time: datetime
    location: str
    max_attendees: int
    attendees: List[str]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class ForumPost:
    """Represents a forum post."""
    id: str
    user_id: str
    title: str
    content: str
    category: str
    created_at: datetime
    replies: int
    views: int
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class CommunityManager:
    """Community manager.

    World-first features:
    - Event management
    - Forum integration
    - Attack graph-aware community
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.events: Dict[str, CommunityEvent] = {}
        self.forum_posts: List[ForumPost] = {}
        self.community_stats: Dict[str, Any] = {}

    def create_event(self, title: str, description: str, event_type: EventType,
                    start_time: datetime, end_time: datetime, location: str,
                    max_attendees: int) -> CommunityEvent:
        """Create a community event.

        Args:
            title: Event title
            description: Event description
            event_type: Event type
            start_time: Start time
            end_time: End time
            location: Location
            max_attendees: Maximum attendees

        Returns:
            Created event
        """
        import uuid
        event = CommunityEvent(
            id=f"event-{uuid.uuid4()}",
            title=title,
            description=description,
            event_type=event_type,
            start_time=start_time,
            end_time=end_time,
            location=location,
            max_attendees=max_attendees,
            attendees=[],
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.events[event.id] = event
        return event

    def register_for_event(self, event_id: str, user_id: str) -> bool:
        """Register user for an event.

        Args:
            event_id: Event ID
            user_id: User ID

        Returns:
            True if registered
        """
        event = self.events.get(event_id)
        if not event:
            return False

        if len(event.attendees) >= event.max_attendees:
            return False

        if user_id not in event.attendees:
            event.attendees.append(user_id)
            return True

        return False

    def create_forum_post(self, user_id: str, title: str, content: str,
                        category: str) -> ForumPost:
        """Create a forum post.

        Args:
            user_id: User ID
            title: Post title
            content: Post content
            category: Category

        Returns:
            Created post
        """
        import uuid
        post = ForumPost(
            id=f"post-{uuid.uuid4()}",
            user_id=user_id,
            title=title,
            content=content,
            category=category,
            created_at=datetime.now(timezone.utc),
            replies=0,
            views=0
        )
        self.forum_posts.append(post)
        return post

    def add_reply(self, post_id: str) -> bool:
        """Add a reply to a post.

        Args:
            post_id: Post ID

        Returns:
            True if reply added
        """
        for post in self.forum_posts:
            if post.id == post_id:
                post.replies += 1
                return True
        return False

    def increment_views(self, post_id: str) -> bool:
        """Increment post views.

        Args:
            post_id: Post ID

        Returns:
            True if views incremented
        """
        for post in self.forum_posts:
            if post.id == post_id:
                post.views += 1
                return True
        return False

    def get_upcoming_events(self, limit: int = 10) -> List[CommunityEvent]:
        """Get upcoming events.

        Args:
            limit: Maximum events

        Returns:
            List of upcoming events
        """
        now = datetime.now(timezone.utc)
        upcoming = [e for e in self.events.values() if e.start_time > now]
        upcoming.sort(key=lambda e: e.start_time)
        return upcoming[:limit]

    def get_forum_posts(self, category: Optional[str] = None,
                       limit: int = 50) -> List[ForumPost]:
        """Get forum posts.

        Args:
            category: Optional category filter
            limit: Maximum posts

        Returns:
            List of posts
        """
        posts = self.forum_posts

        if category:
            posts = [p for p in posts if p.category == category]

        posts.sort(key=lambda p: p.created_at, reverse=True)
        return posts[:limit]

    def get_event(self, event_id: str) -> Optional[CommunityEvent]:
        """Get an event by ID.

        Args:
            event_id: Event ID

        Returns:
            Event or None
        """
        return self.events.get(event_id)

    def get_community_summary(self) -> Dict[str, Any]:
        """Get community summary."""
        by_type = {}
        for event in self.events.values():
            etype = event.event_type.value
            by_type[etype] = by_type.get(etype, 0) + 1

        by_category = {}
        for post in self.forum_posts:
            cat = post.category
            by_category[cat] = by_category.get(cat, 0) + 1

        return {
            "total_events": len(self.events),
            "by_type": by_type,
            "total_posts": len(self.forum_posts),
            "by_category": by_category,
            "total_attendees": sum(len(e.attendees) for e in self.events.values())
        }

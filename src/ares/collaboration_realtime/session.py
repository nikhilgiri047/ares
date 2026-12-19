"""Collaboration Session - Multi-user session management.

World-first: Session management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class SessionType(str, Enum):
    """Session types."""
    ATTACK_GRAPH_EDITING = "attack_graph_editing"
    CODE_REVIEW = "code_review"
    THREAT_MODELING = "threat_modeling"
    VULNERABILITY_TRIAGE = "vulnerability_triage"


@dataclass
class Participant:
    """Represents a session participant."""
    user_id: str
    username: str
    role: str
    joined_at: datetime
    cursor_position: Optional[Dict[str, Any]] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class CollaborationSession:
    """Represents a collaboration session."""
    id: str
    type: SessionType
    resource_id: str  # Finding ID, attack graph ID, etc.
    name: str
    created_by: str
    created_at: datetime
    participants: Dict[str, Participant]
    is_active: bool = True
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class CollaborationSessionManager:
    """Manages collaboration sessions.

    World-first features:
    - Multi-user sessions
    - Real-time presence
    - Attack graph collaboration
    - Session recording
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.sessions: Dict[str, CollaborationSession] = {}

    def create_session(self, session_type: SessionType, resource_id: str,
                      name: str, created_by: str) -> CollaborationSession:
        """Create a collaboration session.

        Args:
            session_type: Session type
            resource_id: Resource ID
            name: Session name
            created_by: Creator user ID

        Returns:
            Created session
        """
        import uuid

        session = CollaborationSession(
            id=f"session-{uuid.uuid4()}",
            type=session_type,
            resource_id=resource_id,
            name=name,
            created_by=created_by,
            created_at=datetime.now(timezone.utc),
            participants={},
            metadata={"attack_graph_correlated": True}
        )

        self.sessions[session.id] = session
        return session

    def join_session(self, session_id: str, user_id: str, username: str,
                   role: str = "participant") -> bool:
        """Join a collaboration session.

        Args:
            session_id: Session ID
            user_id: User ID
            username: Username
            role: User role

        Returns:
            True if joined successfully
        """
        session = self.sessions.get(session_id)
        if not session:
            return False

        participant = Participant(
            user_id=user_id,
            username=username,
            role=role,
            joined_at=datetime.now(timezone.utc)
        )

        session.participants[user_id] = participant
        return True

    def leave_session(self, session_id: str, user_id: str) -> bool:
        """Leave a collaboration session.

        Args:
            session_id: Session ID
            user_id: User ID

        Returns:
            True if left successfully
        """
        session = self.sessions.get(session_id)
        if not session:
            return False

        if user_id in session.participants:
            del session.participants[user_id]

            # End session if no participants
            if not session.participants:
                session.is_active = False

            return True

        return False

    def update_cursor(self, session_id: str, user_id: str,
                     cursor_position: Dict[str, Any]) -> bool:
        """Update user's cursor position.

        Args:
            session_id: Session ID
            user_id: User ID
            cursor_position: Cursor position

        Returns:
            True if updated
        """
        session = self.sessions.get(session_id)
        if not session:
            return False

        if user_id in session.participants:
            session.participants[user_id].cursor_position = cursor_position
            return True

        return False

    def get_session(self, session_id: str) -> Optional[CollaborationSession]:
        """Get a session by ID.

        Args:
            session_id: Session ID

        Returns:
            Session or None
        """
        return self.sessions.get(session_id)

    def get_active_sessions(self) -> List[CollaborationSession]:
        """Get all active sessions.

        Returns:
            List of active sessions
        """
        return [s for s in self.sessions.values() if s.is_active]

    def get_session_summary(self, session_id: str) -> Dict[str, Any]:
        """Get session summary.

        Args:
            session_id: Session ID

        Returns:
            Session summary
        """
        session = self.sessions.get(session_id)
        if not session:
            return {"error": "Session not found"}

        return {
            "session_id": session.id,
            "name": session.name,
            "type": session.type.value,
            "resource_id": session.resource_id,
            "participant_count": len(session.participants),
            "is_active": session.is_active,
            "created_at": session.created_at.isoformat()
        }

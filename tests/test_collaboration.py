"""Unit tests for Real-time Collaboration module."""

from datetime import datetime, timezone

from src.ares.collaboration_realtime.session import CollaborationSessionManager, SessionType
from src.ares.collaboration_realtime.editor import RealTimeEditor, EditOperation


def test_session_manager_initialization():
    """Test session manager initialization."""
    manager = CollaborationSessionManager()
    assert manager is not None


def test_create_session():
    """Test creating a collaboration session."""
    manager = CollaborationSessionManager()
    session = manager.create_session(
        session_type=SessionType.CODE_REVIEW,
        resource_id="finding-1",
        name="test-session",
        created_by="user-1",
    )
    assert session.name == "test-session"
    assert session.created_by == "user-1"


def test_join_session():
    """Test joining a session."""
    manager = CollaborationSessionManager()
    session = manager.create_session(
        session_type=SessionType.CODE_REVIEW,
        resource_id="finding-1",
        name="test",
        created_by="user-1",
    )
    joined = manager.join_session(
        session_id=session.id,
        user_id="user-2",
        username="user2",
    )
    assert joined is True
    participant = session.participants["user-2"]
    assert participant.user_id == "user-2"
    assert participant.username == "user2"


def test_editor_initialization():
    """Test real-time editor initialization."""
    editor = RealTimeEditor()
    assert editor is not None


def test_apply_edit():
    """Test applying an edit."""
    editor = RealTimeEditor()
    editor.create_document("doc-1", "hello")
    operation = EditOperation(
        operation_type="insert",
        position=5,
        length=0,
        content=" world",
        user_id="user-1",
        timestamp=datetime.now(timezone.utc),
        revision=0,
    )
    applied = editor.apply_edit("doc-1", operation)
    assert applied is True
    assert editor.get_document("doc-1") == "hello world"
    assert editor.get_edit_history("doc-1")[0].user_id == "user-1"

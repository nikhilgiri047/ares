"""Unit tests for Real-time Collaboration module."""

import pytest
from src.ares.collaboration_realtime.session import CollaborationSessionManager, Participant
from src.ares.collaboration_realtime.editor import RealTimeEditor, EditOperation


def test_session_manager_initialization():
    """Test session manager initialization."""
    manager = CollaborationSessionManager()
    assert manager is not None


def test_create_session():
    """Test creating a collaboration session."""
    manager = CollaborationSessionManager()
    session = manager.create_session(
        name="test-session",
        created_by="user-1"
    )
    assert session.name == "test-session"
    assert session.created_by == "user-1"


def test_join_session():
    """Test joining a session."""
    manager = CollaborationSessionManager()
    session = manager.create_session(name="test", created_by="user-1")
    participant = manager.join_session(
        session_id=session.id,
        user_id="user-2",
        username="user2"
    )
    assert participant.user_id == "user-2"
    assert participant.username == "user2"


def test_editor_initialization():
    """Test real-time editor initialization."""
    editor = RealTimeEditor()
    assert editor is not None


def test_apply_edit():
    """Test applying an edit."""
    editor = RealTimeEditor()
    operation = EditOperation(
        user_id="user-1",
        position=0,
        text="test",
        operation="insert"
    )
    result = editor.apply_edit(operation)
    assert result.user_id == "user-1"
    assert isinstance(result.success, bool)

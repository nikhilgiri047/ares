"""Unit tests for Zero Trust module."""

from datetime import datetime, timezone

from src.ares.zero_trust.authenticator import Authenticator
from src.ares.zero_trust.authorizer import Authorizer, Permission
from src.ares.zero_trust.trust_evaluator import TrustEvaluator
from src.ares.zero_trust.context import RequestContext


def _context(user_id="user-1"):
    return RequestContext(
        user_id=user_id,
        session_id="session-1",
        request_id="request-1",
        resource="scan",
        action="create",
        timestamp=datetime.now(timezone.utc),
    )


def test_authenticator_initialization():
    """Test authenticator initialization."""
    authenticator = Authenticator()
    assert authenticator is not None


def test_authenticate():
    """Test authentication."""
    authenticator = Authenticator()
    result = authenticator.authenticate(
        _context(),
        {"password": "test", "totp_code": "123456"},
    )
    assert result.user_id == "user-1"
    assert result.success is True
    assert result.confidence > 0


def test_authorizer_initialization():
    """Test authorizer initialization."""
    authorizer = Authorizer()
    assert authorizer is not None


def test_check_permission():
    """Test permission checks for direct permissions, policies, and denials."""
    authorizer = Authorizer()
    authorizer.assign_permissions("user-1", [Permission.SCAN])
    granted = authorizer.authorize(_context("user-1"), Permission.SCAN)
    assert granted.allowed is True

    denied = authorizer.authorize(_context("user-1"), Permission.DELETE)
    assert denied.allowed is False

    # Unassigned policy must not grant access, assigned policy must.
    assert authorizer.authorize(_context("user-2"), Permission.READ).allowed is False
    authorizer.assign_policy("user-2", "analyst_policy")
    allowed = authorizer.authorize(_context("user-2"), Permission.READ)
    assert allowed.allowed is True
    assert "analyst_policy" in allowed.evaluated_policies


def test_trust_evaluator_initialization():
    """Test trust evaluator initialization."""
    evaluator = TrustEvaluator()
    assert evaluator is not None


def test_calculate_trust_score():
    """Test trust score calculation."""
    evaluator = TrustEvaluator()
    score = evaluator.evaluate_trust(_context())
    assert score.user_id == "user-1"
    assert 0 <= score.score <= 100

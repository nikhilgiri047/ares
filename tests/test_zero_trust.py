"""Unit tests for Zero Trust module."""

import pytest
from src.ares.zero_trust.authenticator import Authenticator, AuthMethod, AuthResult
from src.ares.zero_trust.authorizer import Authorizer, Permission
from src.ares.zero_trust.trust_evaluator import TrustEvaluator, TrustLevel


def test_authenticator_initialization():
    """Test authenticator initialization."""
    authenticator = Authenticator()
    assert authenticator is not None


def test_authenticate():
    """Test authentication."""
    authenticator = Authenticator()
    result = authenticator.authenticate(
        user_id="user-1",
        method=AuthMethod.MFA,
        credentials={"password": "test", "otp": "123456"}
    )
    assert result.user_id == "user-1"
    assert isinstance(result.success, bool)


def test_authorizer_initialization():
    """Test authorizer initialization."""
    authorizer = Authorizer()
    assert authorizer is not None


def test_check_permission():
    """Test permission check."""
    authorizer = Authorizer()
    result = authorizer.check_permission(
        user_id="user-1",
        permission=Permission.SCAN_CREATE,
        context={}
    )
    assert result.user_id == "user-1"
    assert isinstance(result.granted, bool)


def test_trust_evaluator_initialization():
    """Test trust evaluator initialization."""
    evaluator = TrustEvaluator()
    assert evaluator is not None


def test_calculate_trust_score():
    """Test trust score calculation."""
    evaluator = TrustEvaluator()
    score = evaluator.calculate_trust_score(
        user_id="user-1",
        context={"device_score": 0.9, "location_score": 0.8}
    )
    assert score.user_id == "user-1"
    assert 0 <= score.score <= 1

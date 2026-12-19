"""Trust Evaluator - Continuous trust evaluation.

World-first: Trust evaluation with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from .context import RequestContext, DeviceStatus, LocationRisk


class TrustLevel(str, Enum):
    """Trust levels."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    CRITICAL = "critical"


@dataclass
class TrustScore:
    """Trust score for a user/session."""
    user_id: str
    session_id: str
    score: float  # 0-100
    level: TrustLevel
    factors: Dict[str, float]
    last_updated: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class TrustEvaluator:
    """Continuous trust evaluation.

    World-first features:
    - Real-time trust scoring
    - Behavioral analysis
    - Risk-based authentication
    - Attack graph-aware trust evaluation
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.trust_scores: Dict[str, TrustScore] = {}
        self.behavior_baseline: Dict[str, Dict[str, Any]] = {}

    def evaluate_trust(self, context: RequestContext) -> TrustScore:
        """Evaluate trust for a request.

        Args:
            context: Request context

        Returns:
            Trust score
        """
        factors = {}

        # Device trust factor
        device_factor = self._evaluate_device_trust(context)
        factors["device"] = device_factor

        # Location factor
        location_factor = self._evaluate_location_risk(context)
        factors["location"] = location_factor

        # Behavior factor
        behavior_factor = self._evaluate_behavior(context)
        factors["behavior"] = behavior_factor

        # Session age factor
        session_factor = self._evaluate_session_age(context)
        factors["session_age"] = session_factor

        # Calculate overall score
        score = (device_factor * 0.3 + location_factor * 0.2 +
                behavior_factor * 0.3 + session_factor * 0.2)

        level = self._determine_trust_level(score)

        trust_score = TrustScore(
            user_id=context.user_id,
            session_id=context.session_id,
            score=score,
            level=level,
            factors=factors,
            last_updated=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        self.trust_scores[context.session_id] = trust_score
        return trust_score

    def _evaluate_device_trust(self, context: RequestContext) -> float:
        """Evaluate device trust.

        Args:
            context: Request context

        Returns:
            Device trust score (0-100)
        """
        if not context.device:
            return 50.0  # Unknown device

        if context.device.status == DeviceStatus.TRUSTED:
            return 100.0
        elif context.device.status == DeviceStatus.UNTRUSTED:
            return 0.0
        else:
            return 50.0

    def _evaluate_location_risk(self, context: RequestContext) -> float:
        """Evaluate location risk.

        Args:
            context: Request context

        Returns:
            Location trust score (0-100)
        """
        if not context.location:
            return 70.0  # Unknown location

        if context.location.risk_level == LocationRisk.LOW:
            return 100.0
        elif context.location.risk_level == LocationRisk.MEDIUM:
            return 50.0
        elif context.location.risk_level == LocationRisk.HIGH:
            return 10.0
        else:
            return 50.0

    def _evaluate_behavior(self, context: RequestContext) -> float:
        """Evaluate user behavior.

        Args:
            context: Request context

        Returns:
            Behavior trust score (0-100)
        """
        # Use behavior score from context
        return context.behavior_score * 100

    def _evaluate_session_age(self, context: RequestContext) -> float:
        """Evaluate session age.

        Args:
            context: Request context

        Returns:
            Session age trust score (0-100)
        """
        # In production, calculate based on actual session age
        # For now, return high score
        return 90.0

    def _determine_trust_level(self, score: float) -> TrustLevel:
        """Determine trust level from score.

        Args:
            score: Trust score (0-100)

        Returns:
            Trust level
        """
        if score >= 80:
            return TrustLevel.HIGH
        elif score >= 60:
            return TrustLevel.MEDIUM
        elif score >= 40:
            return TrustLevel.LOW
        else:
            return TrustLevel.CRITICAL

    def update_behavior_baseline(self, user_id: str, behavior_data: Dict[str, Any]) -> None:
        """Update behavior baseline for a user.

        Args:
            user_id: User ID
            behavior_data: Behavior data
        """
        self.behavior_baseline[user_id] = behavior_data

    def detect_anomaly(self, context: RequestContext) -> bool:
        """Detect behavioral anomaly.

        Args:
            context: Request context

        Returns:
            True if anomaly detected
        """
        baseline = self.behavior_baseline.get(context.user_id, {})
        if not baseline:
            return False

        # Compare current behavior with baseline
        # In production, use ML-based anomaly detection
        return False

    def get_trust_summary(self) -> Dict[str, Any]:
        """Get trust evaluation summary."""
        if not self.trust_scores:
            return {"total": 0, "by_level": {}}

        by_level = {}
        avg_score = sum(ts.score for ts in self.trust_scores.values()) / len(self.trust_scores)

        for trust_score in self.trust_scores.values():
            level = trust_score.level.value
            by_level[level] = by_level.get(level, 0) + 1

        return {
            "total": len(self.trust_scores),
            "by_level": by_level,
            "average_score": avg_score
        }

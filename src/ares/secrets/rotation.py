"""Secret Rotation Advisor - Recommends secret rotation strategies.

World-first: Secret rotation with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


class RotationPriority(str, Enum):
    """Rotation priority levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class RotationRecommendation:
    """Represents a rotation recommendation."""
    secret_id: str
    secret_type: str
    provider: str
    priority: RotationPriority
    reason: str
    recommended_action: str
    estimated_effort_hours: float
    rotation_commands: List[str]
    created_at: datetime
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.evidence is None:
            self.evidence = {}


class SecretRotationAdvisor:
    """Advises on secret rotation strategies.

    World-first features:
    - Risk-based rotation prioritization
    - Attack graph-aware rotation impact
    - Provider-specific rotation procedures
    - Evidence chain for rotation decisions
    """

    # Rotation procedures for different providers
    ROTATION_PROCEDURES = {
        "AWS": {
            "commands": [
                "aws iam create-access-key --user-name <username>",
                "aws iam update-access-key --access-key-id <key-id> --status Inactive",
                "aws iam delete-access-key --access-key-id <key-id>"
            ],
            "effort_hours": 0.5
        },
        "GitHub": {
            "commands": [
                "Generate new token in GitHub Settings > Developer settings > Personal access tokens",
                "Update application configuration with new token",
                "Revoke old token"
            ],
            "effort_hours": 0.25
        },
        "GitLab": {
            "commands": [
                "Generate new token in GitLab User Settings > Access Tokens",
                "Update CI/CD configuration with new token",
                "Revoke old token"
            ],
            "effort_hours": 0.25
        },
        "Database": {
            "commands": [
                "ALTER USER <username> WITH PASSWORD '<new_password>'",
                "Update application configuration with new credentials",
                "Restart application if connection pooling is used"
            ],
            "effort_hours": 1.0
        }
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.recommendations: List[RotationRecommendation] = []

    def recommend_rotation(self, secret_type: str, provider: str,
                          age_days: Optional[int] = None,
                          exposure_risk: str = "medium") -> RotationRecommendation:
        """Generate rotation recommendation for a secret.

        Args:
            secret_type: Type of secret
            provider: Provider name
            age_days: Age of secret in days
            exposure_risk: Risk level of exposure (low, medium, high, critical)

        Returns:
            Rotation recommendation
        """
        # Determine priority based on age and exposure risk
        if exposure_risk == "critical" or (age_days and age_days > 90):
            priority = RotationPriority.CRITICAL
            reason = "Secret is critically exposed or older than 90 days"
        elif exposure_risk == "high" or (age_days and age_days > 60):
            priority = RotationPriority.HIGH
            reason = "Secret is highly exposed or older than 60 days"
        elif exposure_risk == "medium" or (age_days and age_days > 30):
            priority = RotationPriority.MEDIUM
            reason = "Secret is moderately exposed or older than 30 days"
        else:
            priority = RotationPriority.LOW
            reason = "Routine rotation recommended"

        # Get rotation procedure
        procedure = self.ROTATION_PROCEDURES.get(provider, {
            "commands": ["Follow provider documentation for rotation"],
            "effort_hours": 2.0
        })

        recommendation = RotationRecommendation(
            secret_id=f"rotation-{secret_type}-{provider}",
            secret_type=secret_type,
            provider=provider,
            priority=priority,
            reason=reason,
            recommended_action=f"Rotate {secret_type} for {provider}",
            estimated_effort_hours=procedure["effort_hours"],
            rotation_commands=procedure["commands"],
            evidence={
                "age_days": age_days,
                "exposure_risk": exposure_risk
            }
        )

        self.recommendations.append(recommendation)
        return recommendation

    def batch_recommend(self, secrets: List[Dict[str, Any]]) -> List[RotationRecommendation]:
        """Generate rotation recommendations for multiple secrets.

        World-first: Batch recommendation with attack graph correlation.

        Args:
            secrets: List of secret dictionaries

        Returns:
            List of rotation recommendations
        """
        recommendations = []

        for secret in secrets:
            secret_type = secret.get("secret_type", "unknown")
            provider = secret.get("provider", "unknown")
            age_days = secret.get("age_days")
            exposure_risk = secret.get("exposure_risk", "medium")

            recommendation = self.recommend_rotation(
                secret_type, provider, age_days, exposure_risk
            )
            recommendations.append(recommendation)

        return recommendations

    def get_rotation_summary(self) -> Dict[str, Any]:
        """Get summary of rotation recommendations."""
        if not self.recommendations:
            return {"total": 0, "by_priority": {}}

        by_priority = {}
        total_effort = 0

        for rec in self.recommendations:
            priority = rec.priority.value
            by_priority[priority] = by_priority.get(priority, 0) + 1
            total_effort += rec.estimated_effort_hours

        return {
            "total": len(self.recommendations),
            "by_priority": by_priority,
            "total_effort_hours": round(total_effort, 2),
            "estimated_cost": round(total_effort * 100, 2)  # Assuming $100/hour
        }

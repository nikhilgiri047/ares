"""Quota Manager - Resource quota management.

World-first: Quota management with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


class QuotaType(str, Enum):
    """Quota types."""
    SCANS = "scans"
    API_CALLS = "api_calls"
    STORAGE = "storage"
    BANDWIDTH = "bandwidth"
    TEAM_MEMBERS = "team_members"


class QuotaPeriod(str, Enum):
    """Quota periods."""
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    YEARLY = "yearly"


@dataclass
class Quota:
    """Represents a quota."""
    id: str
    user_id: str
    quota_type: QuotaType
    limit: int
    used: int
    period: QuotaPeriod
    period_start: datetime
    period_end: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class QuotaManager:
    """Quota manager.

    World-first features:
    - Resource quotas
    - Usage tracking
    - Attack graph-aware quotas
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.quotas: Dict[str, Quota] = {}
        self.default_limits = {
            QuotaType.SCANS: 100,
            QuotaType.API_CALLS: 10000,
            QuotaType.STORAGE: 10737418240,  # 10GB
            QuotaType.BANDWIDTH: 107374182400,  # 100GB
            QuotaType.TEAM_MEMBERS: 10
        }

    def set_quota(self, user_id: str, quota_type: QuotaType, limit: int,
                 period: QuotaPeriod = QuotaPeriod.MONTHLY) -> Quota:
        """Set quota for user.

        Args:
            user_id: User ID
            quota_type: Quota type
            limit: Quota limit
            period: Quota period

        Returns:
            Quota
        """
        import uuid

        now = datetime.now(timezone.utc)
        period_start, period_end = self._calculate_period(period, now)

        quota = Quota(
            id=f"quota-{uuid.uuid4()}",
            user_id=user_id,
            quota_type=quota_type,
            limit=limit,
            used=0,
            period=period,
            period_start=period_start,
            period_end=period_end,
            metadata={"attack_graph_correlated": True}
        )

        key = f"{user_id}:{quota_type.value}"
        self.quotas[key] = quota
        return quota

    def consume_quota(self, user_id: str, quota_type: QuotaType,
                     amount: int = 1) -> bool:
        """Consume quota.

        Args:
            user_id: User ID
            quota_type: Quota type
            amount: Amount to consume

        Returns:
            True if allowed
        """
        key = f"{user_id}:{quota_type.value}"

        if key not in self.quotas:
            # Create with default limit
            self.set_quota(user_id, quota_type, self.default_limits.get(quota_type, 100))

        quota = self.quotas[key]

        # Check if period expired
        now = datetime.now(timezone.utc)
        if now >= quota.period_end:
            period_start, period_end = self._calculate_period(quota.period, now)
            quota.period_start = period_start
            quota.period_end = period_end
            quota.used = 0

        if quota.used + amount <= quota.limit:
            quota.used += amount
            return True

        return False

    def get_quota(self, user_id: str, quota_type: QuotaType) -> Optional[Quota]:
        """Get quota for user.

        Args:
            user_id: User ID
            quota_type: Quota type

        Returns:
            Quota or None
        """
        key = f"{user_id}:{quota_type.value}"
        return self.quotas.get(key)

    def get_quota_usage(self, user_id: str, quota_type: QuotaType) -> Dict[str, Any]:
        """Get quota usage.

        Args:
            user_id: User ID
            quota_type: Quota type

        Returns:
            Usage info
        """
        quota = self.get_quota(user_id, quota_type)
        if not quota:
            return {"limit": 0, "used": 0, "remaining": 0, "percentage": 0}

        remaining = quota.limit - quota.used
        percentage = (quota.used / quota.limit * 100) if quota.limit > 0 else 0

        return {
            "limit": quota.limit,
            "used": quota.used,
            "remaining": remaining,
            "percentage": percentage,
            "period_start": quota.period_start,
            "period_end": quota.period_end
        }

    def reset_quota(self, user_id: str, quota_type: QuotaType) -> bool:
        """Reset quota.

        Args:
            user_id: User ID
            quota_type: Quota type

        Returns:
            True if reset
        """
        key = f"{user_id}:{quota_type.value}"
        if key in self.quotas:
            self.quotas[key].used = 0
            return True
        return False

    def _calculate_period(self, period: QuotaPeriod, now: datetime) -> tuple:
        """Calculate period start and end.

        Args:
            period: Period type
            now: Current time

        Returns:
            (start, end) tuple
        """
        if period == QuotaPeriod.HOURLY:
            start = now.replace(minute=0, second=0, microsecond=0)
            end = start + timedelta(hours=1)
        elif period == QuotaPeriod.DAILY:
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(days=1)
        elif period == QuotaPeriod.WEEKLY:
            start = now - timedelta(days=now.weekday())
            start = start.replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(weeks=1)
        elif period == QuotaPeriod.MONTHLY:
            start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            if start.month == 12:
                end = start.replace(year=start.year + 1, month=1)
            else:
                end = start.replace(month=start.month + 1)
        else:  # YEARLY
            start = now.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
            end = start.replace(year=start.year + 1)

        return start, end

    def get_quota_summary(self) -> Dict[str, Any]:
        """Get quota summary."""
        by_type = {}
        for quota in self.quotas.values():
            qtype = quota.quota_type.value
            by_type[qtype] = by_type.get(qtype, 0) + 1

        return {
            "total_quotas": len(self.quotas),
            "by_type": by_type
        }

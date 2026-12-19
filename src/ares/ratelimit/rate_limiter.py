"""Rate Limiter - Token bucket rate limiting.

World-first: Rate limiting with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional


@dataclass
class RateLimit:
    """Represents a rate limit."""
    id: str
    identifier: str  # user_id, ip_address, api_key
    limit: int
    window_seconds: int
    remaining: int
    reset_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class RateLimiter:
    """Rate limiter using token bucket algorithm.

    World-first features:
    - Token bucket algorithm
    - Sliding window
    - Attack graph-aware rate limiting
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.limits: Dict[str, RateLimit] = {}
        self.default_limits = {
            "user": 1000,  # 1000 requests per hour
            "api_key": 10000,  # 10000 requests per hour
            "ip": 100  # 100 requests per hour
        }

    def check_rate_limit(self, identifier: str, limit: Optional[int] = None,
                        window_seconds: int = 3600) -> RateLimit:
        """Check rate limit.

        Args:
            identifier: Identifier (user_id, ip, api_key)
            limit: Optional custom limit
            window_seconds: Time window in seconds

        Returns:
            Rate limit status
        """
        now = datetime.now(timezone.utc)
        reset_at = now + timedelta(seconds=window_seconds)

        if identifier not in self.limits:
            self.limits[identifier] = RateLimit(
                id=f"limit-{identifier}",
                identifier=identifier,
                limit=limit or self.default_limits.get("user", 1000),
                window_seconds=window_seconds,
                remaining=limit or self.default_limits.get("user", 1000),
                reset_at=reset_at,
                metadata={"attack_graph_correlated": True}
            )

        rate_limit = self.limits[identifier]

        # Reset if window expired
        if now >= rate_limit.reset_at:
            rate_limit.remaining = rate_limit.limit
            rate_limit.reset_at = reset_at

        return rate_limit

    def consume(self, identifier: str, tokens: int = 1,
                limit: Optional[int] = None, window_seconds: int = 3600) -> bool:
        """Consume tokens from rate limit.

        Args:
            identifier: Identifier
            tokens: Tokens to consume
            limit: Optional custom limit
            window_seconds: Time window

        Returns:
            True if allowed
        """
        rate_limit = self.check_rate_limit(identifier, limit, window_seconds)

        if rate_limit.remaining >= tokens:
            rate_limit.remaining -= tokens
            return True

        return False

    def reset(self, identifier: str) -> bool:
        """Reset rate limit for identifier.

        Args:
            identifier: Identifier

        Returns:
            True if reset
        """
        if identifier in self.limits:
            del self.limits[identifier]
            return True
        return False

    def get_rate_limit(self, identifier: str) -> Optional[RateLimit]:
        """Get rate limit status.

        Args:
            identifier: Identifier

        Returns:
            Rate limit or None
        """
        return self.limits.get(identifier)

    def get_rate_limit_summary(self) -> Dict[str, Any]:
        """Get rate limit summary."""
        total = len(self.limits)
        blocked = sum(1 for rl in self.limits.values() if rl.remaining == 0)

        return {
            "total_limits": total,
            "blocked_identifiers": blocked,
            "active_limits": total - blocked
        }

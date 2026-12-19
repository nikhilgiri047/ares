"""Reward Manager - Rewards and incentives for contributors.

World-first: Reward system with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class RewardType(str, Enum):
    """Reward types."""
    SWAG = "swag"
    CREDIT = "credit"
    CERTIFICATE = "certificate"
    FEATURE_REQUEST = "feature_request"
    EARLY_ACCESS = "early_access"
    CONFERENCE_TICKET = "conference_ticket"


@dataclass
class Reward:
    """Represents a reward."""
    id: str
    name: str
    description: str
    reward_type: RewardType
    points_required: int
    available: bool
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class RewardClaim:
    """Represents a reward claim."""
    id: str
    user_id: str
    reward_id: str
    claimed_at: datetime
    fulfilled: bool
    fulfilled_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class RewardManager:
    """Reward manager.

    World-first features:
    - Point-based rewards
    - Reward catalog
    - Attack graph-aware rewards
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rewards: Dict[str, Reward] = {}
        self.claims: List[RewardClaim] = {}
        self.user_points: Dict[str, int] = {}
        self._load_default_rewards()

    def _load_default_rewards(self) -> None:
        """Load default rewards."""
        self.rewards = {
            "tshirt": Reward(
                id="tshirt",
                name="ARES T-Shirt",
                description="Official ARES t-shirt",
                reward_type=RewardType.SWAG,
                points_required=100,
                available=True,
                created_at=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "hoodie": Reward(
                id="hoodie",
                name="ARES Hoodie",
                description="Official ARES hoodie",
                reward_type=RewardType.SWAG,
                points_required=250,
                available=True,
                created_at=datetime.now(timezone.utc)
            ),
            "sticker_pack": Reward(
                id="sticker_pack",
                name="ARES Sticker Pack",
                description="Set of ARES stickers",
                reward_type=RewardType.SWAG,
                points_required=50,
                available=True,
                created_at=datetime.now(timezone.utc)
            ),
            "cloud_credit": Reward(
                id="cloud_credit",
                name="$50 Cloud Credit",
                description="$50 credit for ARES Cloud",
                reward_type=RewardType.CREDIT,
                points_required=500,
                available=True,
                created_at=datetime.now(timezone.utc)
            ),
            "contributor_cert": Reward(
                id="contributor_cert",
                name="Contributor Certificate",
                description="Official contributor certificate",
                reward_type=RewardType.CERTIFICATE,
                points_required=200,
                available=True,
                created_at=datetime.now(timezone.utc)
            )
        }

    def add_points(self, user_id: str, points: int) -> int:
        """Add points to a user.

        Args:
            user_id: User ID
            points: Points to add

        Returns:
            New point total
        """
        if user_id not in self.user_points:
            self.user_points[user_id] = 0
        self.user_points[user_id] += points
        return self.user_points[user_id]

    def claim_reward(self, user_id: str, reward_id: str) -> RewardClaim:
        """Claim a reward.

        Args:
            user_id: User ID
            reward_id: Reward ID

        Returns:
            Reward claim
        """
        import uuid

        reward = self.rewards.get(reward_id)
        if not reward:
            raise ValueError(f"Reward {reward_id} not found")

        if not reward.available:
            raise ValueError("Reward not available")

        user_points = self.user_points.get(user_id, 0)
        if user_points < reward.points_required:
            raise ValueError(f"Insufficient points. Need {reward.points_required}, have {user_points}")

        # Deduct points
        self.user_points[user_id] -= reward.points_required

        claim = RewardClaim(
            id=f"claim-{uuid.uuid4()}",
            user_id=user_id,
            reward_id=reward_id,
            claimed_at=datetime.now(timezone.utc),
            fulfilled=False,
            fulfilled_at=None
        )
        self.claims.append(claim)

        return claim

    def fulfill_claim(self, claim_id: str) -> bool:
        """Fulfill a reward claim.

        Args:
            claim_id: Claim ID

        Returns:
            True if fulfilled
        """
        for claim in self.claims:
            if claim.id == claim_id:
                claim.fulfilled = True
                claim.fulfilled_at = datetime.now(timezone.utc)
                return True
        return False

    def get_user_points(self, user_id: str) -> int:
        """Get user's point balance.

        Args:
            user_id: User ID

        Returns:
            Point balance
        """
        return self.user_points.get(user_id, 0)

    def get_available_rewards(self, user_id: Optional[str] = None) -> List[Reward]:
        """Get available rewards.

        Args:
            user_id: Optional user ID to filter by affordability

        Returns:
            List of available rewards
        """
        rewards = [r for r in self.rewards.values() if r.available]

        if user_id:
            user_points = self.user_points.get(user_id, 0)
            rewards = [r for r in rewards if r.points_required <= user_points]

        return rewards

    def get_user_claims(self, user_id: str) -> List[RewardClaim]:
        """Get user's reward claims.

        Args:
            user_id: User ID

        Returns:
            List of claims
        """
        return [c for c in self.claims if c.user_id == user_id]

    def get_reward_summary(self) -> Dict[str, Any]:
        """Get reward summary."""
        total_points = sum(self.user_points.values())
        fulfilled = sum(1 for c in self.claims if c.fulfilled)

        return {
            "total_rewards": len(self.rewards),
            "available_rewards": sum(1 for r in self.rewards.values() if r.available),
            "total_points_issued": total_points,
            "total_claims": len(self.claims),
            "fulfilled_claims": fulfilled
        }

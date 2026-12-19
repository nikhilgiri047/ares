"""Open Source Ambassador Program - Community ambassador system.

World-first: Ambassador program with attack graph correlation."""

from .ambassador import AmbassadorManager
from .contributor import ContributorTracker
from .rewards import RewardManager
from .community import CommunityManager

__all__ = ["AmbassadorManager", "ContributorTracker", "RewardManager", "CommunityManager"]

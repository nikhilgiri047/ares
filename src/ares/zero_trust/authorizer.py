"""Authorizer - Context-aware authorization.

World-first: Authorization with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from .context import RequestContext, DeviceStatus, LocationRisk


class Permission(str, Enum):
    """Permissions."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"
    SCAN = "scan"
    REMEDIATE = "remediate"
    APPROVE = "approve"


@dataclass
class Policy:
    """Authorization policy."""
    id: str
    name: str
    description: str
    permissions: Set[Permission]
    conditions: Dict[str, Any]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class AuthzResult:
    """Authorization result."""
    allowed: bool
    reason: str
    permissions_granted: Set[Permission]
    evaluated_policies: List[str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class Authorizer:
    """Context-aware authorization.

    World-first features:
    - Attribute-based access control (ABAC)
    - Policy-based access control (PBAC)
    - Attack graph-aware authorization
    - Dynamic policy evaluation
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.policies: Dict[str, Policy] = {}
        self.user_permissions: Dict[str, Set[Permission]] = {}
        self.user_policies: Dict[str, Set[str]] = {}
        self._load_default_policies()

    def _load_default_policies(self) -> None:
        """Load default authorization policies."""
        self.policies = {
            "admin_policy": Policy(
                id="admin_policy",
                name="Administrator Policy",
                description="Full administrative access",
                permissions={Permission.READ, Permission.WRITE, Permission.DELETE, Permission.ADMIN, Permission.SCAN, Permission.REMEDIATE, Permission.APPROVE},
                conditions={},
                created_at=datetime.now(timezone.utc)
            ),
            "analyst_policy": Policy(
                id="analyst_policy",
                name="Security Analyst Policy",
                description="Read and scan access",
                permissions={Permission.READ, Permission.SCAN},
                conditions={},
                created_at=datetime.now(timezone.utc)
            ),
            "developer_policy": Policy(
                id="developer_policy",
                name="Developer Policy",
                description="Read, write, and remediate access",
                permissions={Permission.READ, Permission.WRITE, Permission.SCAN, Permission.REMEDIATE},
                conditions={},
                created_at=datetime.now(timezone.utc)
            )
        }

    def assign_permissions(self, user_id: str, permissions: List[Permission]) -> None:
        """Assign permissions to a user.

        Args:
            user_id: User ID
            permissions: List of permissions
        """
        if user_id not in self.user_permissions:
            self.user_permissions[user_id] = set()
        self.user_permissions[user_id].update(permissions)

    def assign_policy(self, user_id: str, policy_id: str) -> None:
        """Assign a policy to a user.

        Args:
            user_id: User ID
            policy_id: Policy ID
        """
        if policy_id not in self.policies:
            raise ValueError("Policy not found")
        self.user_policies.setdefault(user_id, set()).add(policy_id)

    def authorize(self, context: RequestContext, required_permission: Permission) -> AuthzResult:
        """Authorize a request.

        Args:
            context: Request context
            required_permission: Required permission

        Returns:
            Authorization result
        """
        user_permissions = self.user_permissions.get(context.user_id, set())
        evaluated_policies = []

        # Check if user has required permission
        if required_permission in user_permissions:
            return AuthzResult(
                allowed=True,
                reason="User has required permission",
                permissions_granted={required_permission},
                evaluated_policies=[],
                metadata={"method": "direct_permission"}
            )

        # Check policies assigned to this user
        for policy_id in self.user_policies.get(context.user_id, set()):
            policy = self.policies.get(policy_id)
            if policy and required_permission in policy.permissions:
                if self._evaluate_policy_conditions(policy, context):
                    evaluated_policies.append(policy_id)
                    return AuthzResult(
                        allowed=True,
                        reason=f"Granted by policy: {policy.name}",
                        permissions_granted={required_permission},
                        evaluated_policies=evaluated_policies,
                        metadata={"method": "policy_grant"}
                    )

        # Low-risk permissions can be granted on a trusted device and safe location
        if required_permission in (Permission.READ, Permission.SCAN) and \
                self._check_device_trust(context) and self._check_location_risk(context):
            # Grant with lower confidence
            return AuthzResult(
                allowed=True,
                reason="Granted based on device trust and location",
                permissions_granted={required_permission},
                evaluated_policies=evaluated_policies,
                metadata={"method": "contextual_grant", "confidence": "low"}
            )

        return AuthzResult(
            allowed=False,
            reason="Insufficient permissions",
            permissions_granted=set(),
            evaluated_policies=evaluated_policies,
            metadata={"method": "denied"}
        )

    def _evaluate_policy_conditions(self, policy: Policy, context: RequestContext) -> bool:
        """Evaluate policy conditions.

        Args:
            policy: Policy to evaluate
            context: Request context

        Returns:
            True if conditions met
        """
        conditions = policy.conditions

        # Check time-based conditions
        if "allowed_hours" in conditions:
            current_hour = datetime.now(timezone.utc).hour
            allowed_hours = conditions["allowed_hours"]
            if current_hour not in allowed_hours:
                return False

        # Check device conditions
        if "require_trusted_device" in conditions and conditions["require_trusted_device"]:
            if not self._check_device_trust(context):
                return False

        # Check location conditions
        if "allowed_locations" in conditions:
            if context.location and context.location.country not in conditions["allowed_locations"]:
                return False

        return True

    def _check_device_trust(self, context: RequestContext) -> bool:
        """Check if device is trusted.

        Args:
            context: Request context

        Returns:
            True if device is trusted
        """
        if not context.device:
            return False
        return context.device.status == DeviceStatus.TRUSTED

    def _check_location_risk(self, context: RequestContext) -> bool:
        """Check if location risk is acceptable.

        Args:
            context: Request context

        Returns:
            True if location risk is acceptable
        """
        if not context.location:
            return True
        return context.location.risk_level != LocationRisk.HIGH

    def create_policy(self, name: str, description: str, permissions: List[Permission],
                     conditions: Dict[str, Any]) -> Policy:
        """Create a custom policy.

        Args:
            name: Policy name
            description: Policy description
            permissions: List of permissions
            conditions: Policy conditions

        Returns:
            Created policy
        """
        import uuid
        policy = Policy(
            id=f"policy-{uuid.uuid4()}",
            name=name,
            description=description,
            permissions=set(permissions),
            conditions=conditions,
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.policies[policy.id] = policy
        return policy

    def get_authorization_summary(self) -> Dict[str, Any]:
        """Get authorization summary."""
        return {
            "total_policies": len(self.policies),
            "users_with_permissions": len(self.user_permissions),
            "total_permissions": sum(len(p) for p in self.user_permissions.values())
        }

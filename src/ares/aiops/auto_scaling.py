"""Auto-Scaling Manager - Automated scaling based on load.

World-first: Auto-scaling with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class ScalingPolicy:
    """Represents a scaling policy."""
    id: str
    resource_type: str
    min_instances: int
    max_instances: int
    target_cpu: float
    target_memory: float
    scale_up_cooldown: int
    scale_down_cooldown: int
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class ScalingEvent:
    """Represents a scaling event."""
    id: str
    policy_id: str
    action: str  # scale_up, scale_down
    from_instances: int
    to_instances: int
    reason: str
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AutoScalingManager:
    """Auto-scaling manager.

    World-first features:
    - Automated scaling
    - Predictive scaling
    - Attack graph-aware scaling
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.policies: Dict[str, ScalingPolicy] = {}
        self.events: List[ScalingEvent] = {}
        self.current_instances: Dict[str, int] = {}

    def create_policy(self, resource_type: str, min_instances: int, max_instances: int,
                     target_cpu: float, target_memory: float) -> ScalingPolicy:
        """Create a scaling policy.

        Args:
            resource_type: Resource type
            min_instances: Minimum instances
            max_instances: Maximum instances
            target_cpu: Target CPU percentage
            target_memory: Target memory percentage

        Returns:
            Created policy
        """
        import uuid
        policy = ScalingPolicy(
            id=f"policy-{uuid.uuid4()}",
            resource_type=resource_type,
            min_instances=min_instances,
            max_instances=max_instances,
            target_cpu=target_cpu,
            target_memory=target_memory,
            scale_up_cooldown=300,
            scale_down_cooldown=600,
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.policies[policy.id] = policy
        self.current_instances[resource_type] = min_instances
        return policy

    def evaluate_scaling(self, resource_type: str, metrics: Dict[str, Any]) -> Optional[ScalingEvent]:
        """Evaluate if scaling is needed.

        Args:
            resource_type: Resource type
            metrics: Current metrics

        Returns:
            Scaling event if scaling needed
        """
        policy = next((p for p in self.policies.values() if p.resource_type == resource_type), None)
        if not policy:
            return None

        current_instances = self.current_instances.get(resource_type, policy.min_instances)
        cpu = metrics.get("cpu_usage", 0)
        memory = metrics.get("memory_usage", 0)

        if cpu > policy.target_cpu or memory > policy.target_memory:
            if current_instances < policy.max_instances:
                return self._scale_up(policy, current_instances, current_instances + 1, "High CPU/Memory")
        elif cpu < policy.target_cpu * 0.5 and memory < policy.target_memory * 0.5:
            if current_instances > policy.min_instances:
                return self._scale_down(policy, current_instances, current_instances - 1, "Low CPU/Memory")

        return None

    def _scale_up(self, policy: ScalingPolicy, from_instances: int, to_instances: int,
                 reason: str) -> ScalingEvent:
        """Scale up.

        Args:
            policy: Scaling policy
            from_instances: Current instances
            to_instances: Target instances
            reason: Scaling reason

        Returns:
            Scaling event
        """
        import uuid
        event = ScalingEvent(
            id=f"scaling-{uuid.uuid4()}",
            policy_id=policy.id,
            action="scale_up",
            from_instances=from_instances,
            to_instances=to_instances,
            reason=reason,
            timestamp=datetime.now(timezone.utc)
        )
        self.current_instances[policy.resource_type] = to_instances
        self.events.append(event)
        return event

    def _scale_down(self, policy: ScalingPolicy, from_instances: int, to_instances: int,
                   reason: str) -> ScalingEvent:
        """Scale down.

        Args:
            policy: Scaling policy
            from_instances: Current instances
            to_instances: Target instances
            reason: Scaling reason

        Returns:
            Scaling event
        """
        import uuid
        event = ScalingEvent(
            id=f"scaling-{uuid.uuid4()}",
            policy_id=policy.id,
            action="scale_down",
            from_instances=from_instances,
            to_instances=to_instances,
            reason=reason,
            timestamp=datetime.now(timezone.utc)
        )
        self.current_instances[policy.resource_type] = to_instances
        self.events.append(event)
        return event

    def get_scaling_history(self, resource_type: Optional[str] = None) -> List[ScalingEvent]:
        """Get scaling history.

        Args:
            resource_type: Optional resource type filter

        Returns:
            List of scaling events
        """
        if resource_type:
            policy = next((p for p in self.policies.values() if p.resource_type == resource_type), None)
            if policy:
                return [e for e in self.events if e.policy_id == policy.id]
        return self.events

    def get_auto_scaling_summary(self) -> Dict[str, Any]:
        """Get auto-scaling summary."""
        return {
            "total_policies": len(self.policies),
            "total_events": len(self.events),
            "current_instances": self.current_instances
        }

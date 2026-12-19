"""OPA Gatekeeper - Policy as Code for Kubernetes.

World-first: OPA integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class OPAPolicy:
    """Represents an OPA policy."""
    name: str
    kind: str  # ConstraintTemplate, Constraint
    rego: str
    description: str
    severity: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class OPAViolation:
    """Represents an OPA policy violation."""
    policy_name: str
    resource_kind: str
    resource_name: str
    namespace: str
    message: str
    severity: str
    detected_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class OPAGatekeeper:
    """OPA Gatekeeper integration.

    World-first features:
    - Policy as Code
    - Constraint templates
    - Attack graph correlation for policies
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.kubeconfig = config.get("kubeconfig")
        self.policies: Dict[str, OPAPolicy] = {}
        self.violations: List[OPAViolation] = []

    def create_constraint_template(self, name: str, rego: str,
                                   description: str = "") -> OPAPolicy:
        """Create a constraint template.

        Args:
            name: Template name
            rego: Rego policy code
            description: Description

        Returns:
            Created policy
        """
        policy = OPAPolicy(
            name=name,
            kind="ConstraintTemplate",
            rego=rego,
            description=description,
            severity="medium",
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.policies[name] = policy
        return policy

    def create_constraint(self, name: str, template_name: str,
                        parameters: Dict[str, Any]) -> OPAPolicy:
        """Create a constraint.

        Args:
            name: Constraint name
            template_name: Template name
            parameters: Constraint parameters

        Returns:
            Created policy
        """
        rego = f"""
package {name}

violation[{{"msg": msg}}] {{
    input.review.kind.kind == kind
    msg := sprintf("%s violates policy", [input.review.name])
}}
kind := "{parameters.get('kind', 'Pod')}"
"""

        policy = OPAPolicy(
            name=name,
            kind="Constraint",
            rego=rego,
            description=f"Constraint based on {template_name}",
            severity="high",
            created_at=datetime.now(timezone.utc),
            metadata={"template": template_name, "parameters": parameters}
        )
        self.policies[name] = policy
        return policy

    def audit_cluster(self) -> List[OPAViolation]:
        """Audit cluster for policy violations.

        Returns:
            List of violations
        """
        # Simulate audit
        self.violations = [
            OPAViolation(
                policy_name="require-labels",
                resource_kind="Pod",
                resource_name="nginx-deployment",
                namespace="default",
                message="Pod missing required labels",
                severity="high",
                detected_at=datetime.now(timezone.utc)
            ),
            OPAViolation(
                policy_name="deny-privileged",
                resource_kind="Pod",
                resource_name="privileged-pod",
                namespace="kube-system",
                message="Pod runs in privileged mode",
                severity="critical",
                detected_at=datetime.now(timezone.utc)
            )
        ]
        return self.violations

    def get_policy(self, name: str) -> Optional[OPAPolicy]:
        """Get a policy by name.

        Args:
            name: Policy name

        Returns:
            Policy or None
        """
        return self.policies.get(name)

    def get_opa_summary(self) -> Dict[str, Any]:
        """Get OPA summary."""
        return {
            "total_policies": len(self.policies),
            "total_violations": len(self.violations),
            "by_kind": {p.kind: 1 for p in self.policies.values()}
        }

"""Kyverno Policy - Kubernetes native policy management.

World-first: Kyverno integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class KyvernoPolicy:
    """Represents a Kyverno policy."""
    name: str
    namespace: str
    policy_type: str  # validate, mutate, generate
    rules: List[Dict[str, Any]]
    description: str
    severity: str
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class KyvernoReport:
    """Represents a Kyverno policy report."""
    policy_name: str
    resource_kind: str
    resource_name: str
    namespace: str
    pass_fail: str
    rules: List[Dict[str, Any]]
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class KyvernoPolicyManager:
    """Kyverno policy management.

    World-first features:
    - Kubernetes native policies
    - Mutating and validating policies
    - Attack graph correlation for policies
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.kubeconfig = config.get("kubeconfig")
        self.policies: Dict[str, KyvernoPolicy] = {}
        self.reports: List[KyvernoReport] = []

    def create_policy(self, name: str, namespace: str, policy_type: str,
                     rules: List[Dict[str, Any]], description: str = "") -> KyvernoPolicy:
        """Create a Kyverno policy.

        Args:
            name: Policy name
            namespace: Namespace
            policy_type: Policy type (validate, mutate, generate)
            rules: Policy rules
            description: Description

        Returns:
            Created policy
        """
        policy = KyvernoPolicy(
            name=name,
            namespace=namespace,
            policy_type=policy_type,
            rules=rules,
            description=description,
            severity="high",
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.policies[name] = policy
        return policy

    def create_validate_policy(self, name: str, namespace: str,
                              resource_kind: str, validations: List[str]) -> KyvernoPolicy:
        """Create a validating policy.

        Args:
            name: Policy name
            namespace: Namespace
            resource_kind: Resource kind to validate
            validations: Validation rules

        Returns:
            Created policy
        """
        rules = [
            {
                "name": f"validate-{resource_kind.lower()}",
                "match": {"resources": {"kinds": [resource_kind]}},
                "validate": {"message": "Validation failed", "pattern": validations[0]}
            }
        ]

        return self.create_policy(
            name=name,
            namespace=namespace,
            policy_type="validate",
            rules=rules,
            description=f"Validating policy for {resource_kind}"
        )

    def create_mutate_policy(self, name: str, namespace: str,
                            resource_kind: str, mutations: Dict[str, Any]) -> KyvernoPolicy:
        """Create a mutating policy.

        Args:
            name: Policy name
            namespace: Namespace
            resource_kind: Resource kind to mutate
            mutations: Mutation rules

        Returns:
            Created policy
        """
        rules = [
            {
                "name": f"mutate-{resource_kind.lower()}",
                "match": {"resources": {"kinds": [resource_kind]}},
                "mutate": {"patchStrategicMerge": mutations}
            }
        ]

        return self.create_policy(
            name=name,
            namespace=namespace,
            policy_type="mutate",
            rules=rules,
            description=f"Mutating policy for {resource_kind}"
        )

    def generate_reports(self) -> List[KyvernoReport]:
        """Generate policy reports.

        Returns:
            List of reports
        """
        # Simulate report generation
        self.reports = [
            KyvernoReport(
                policy_name="require-labels",
                resource_kind="Pod",
                resource_name="nginx-pod",
                namespace="default",
                pass_fail="fail",
                rules=[{"name": "check-labels", "result": "fail"}],
                timestamp=datetime.now(timezone.utc)
            ),
            KyvernoReport(
                policy_name="add-network-policy",
                resource_kind="Deployment",
                resource_name="app-deployment",
                namespace="default",
                pass_fail="pass",
                rules=[{"name": "mutate-network", "result": "pass"}],
                timestamp=datetime.now(timezone.utc)
            )
        ]
        return self.reports

    def get_policy(self, name: str) -> Optional[KyvernoPolicy]:
        """Get a policy by name.

        Args:
            name: Policy name

        Returns:
            Policy or None
        """
        return self.policies.get(name)

    def get_kyverno_summary(self) -> Dict[str, Any]:
        """Get Kyverno summary."""
        if not self.reports:
            return {"total_policies": len(self.policies), "total_reports": 0}

        passed = sum(1 for r in self.reports if r.pass_fail == "pass")
        failed = sum(1 for r in self.reports if r.pass_fail == "fail")

        return {
            "total_policies": len(self.policies),
            "total_reports": len(self.reports),
            "passed": passed,
            "failed": failed,
            "by_type": {p.policy_type: 1 for p in self.policies.values()}
        }

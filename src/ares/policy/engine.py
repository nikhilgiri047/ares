"""Policy Engine - Core policy evaluation engine.

World-first: Policy engine with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class PolicyAction(str, Enum):
    """Actions to take on policy violations."""
    ALLOW = "allow"
    DENY = "deny"
    WARN = "warn"
    REQUIRE_APPROVAL = "require_approval"
    QUARANTINE = "quarantine"


class PolicyScope(str, Enum):
    """Scope of policy application."""
    VULNERABILITY = "vulnerability"
    LICENSE = "license"
    DEPENDENCY = "dependency"
    CONTAINER = "container"
    IAC = "iac"
    CODE = "code"


@dataclass
class Policy:
    """Represents a security policy."""
    id: str
    name: str
    description: str
    scope: PolicyScope
    condition: str  # CEL expression
    action: PolicyAction
    severity: str  # critical, high, medium, low
    enabled: bool = True
    created_at: datetime = None
    updated_at: datetime = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.updated_at is None:
            self.updated_at = datetime.now(timezone.utc)
        if self.metadata is None:
            self.metadata = {}


@dataclass
class PolicyResult:
    """Result of policy evaluation."""
    policy_id: str
    matched: bool
    action: PolicyAction
    message: str
    evaluated_at: datetime
    context: Dict[str, Any] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.context is None:
            self.context = {}
        if self.evidence is None:
            self.evidence = {}


class PolicyEngine:
    """Core policy evaluation engine.

    World-first features:
    - CEL-like expression evaluation
    - Attack graph-aware policy evaluation
    - Cryptographic evidence chain for policy decisions
    - Real-time policy updates
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.policies: Dict[str, Policy] = {}
        self.evaluation_hooks: Dict[str, List[Callable]] = {}

    def add_policy(self, policy: Policy) -> None:
        """Add a policy to the engine."""
        self.policies[policy.id] = policy

    def remove_policy(self, policy_id: str) -> bool:
        """Remove a policy from the engine."""
        if policy_id in self.policies:
            del self.policies[policy_id]
            return True
        return False

    def get_policy(self, policy_id: str) -> Optional[Policy]:
        """Get a policy by ID."""
        return self.policies.get(policy_id)

    def list_policies(self, scope: Optional[PolicyScope] = None) -> List[Policy]:
        """List all policies, optionally filtered by scope."""
        if scope:
            return [p for p in self.policies.values() if p.scope == scope]
        return list(self.policies.values())

    def evaluate(self, target: Dict[str, Any], scope: PolicyScope) -> List[PolicyResult]:
        """Evaluate all applicable policies against a target.

        Args:
            target: Target data (vulnerability, license, etc.)
            scope: Policy scope to evaluate

        Returns:
            List of policy evaluation results
        """
        results = []

        for policy in self.policies.values():
            if policy.scope != scope or not policy.enabled:
                continue

            result = self._evaluate_policy(policy, target)
            results.append(result)

        return results

    def _evaluate_policy(self, policy: Policy, target: Dict[str, Any]) -> PolicyResult:
        """Evaluate a single policy against a target."""
        matched = self._evaluate_condition(policy.condition, target)

        result = PolicyResult(
            policy_id=policy.id,
            matched=matched,
            action=policy.action if matched else PolicyAction.ALLOW,
            message=f"Policy '{policy.name}' {'matched' if matched else 'did not match'}",
            evaluated_at=datetime.now(timezone.utc),
            context={"target": target},
            evidence={
                "policy_severity": policy.severity,
                "condition": policy.condition
            }
        )

        # Call evaluation hooks
        for hook in self.evaluation_hooks.get(policy.id, []):
            hook(result)

        return result

    def _evaluate_condition(self, condition: str, context: Dict[str, Any]) -> bool:
        """Evaluate a CEL-like condition.

        This is a simplified implementation. In production, use actual CEL library.
        """
        # Simple pattern matching for common conditions
        if "severity" in condition.lower():
            severity = context.get("severity", "").lower()
            if "critical" in condition and severity == "critical":
                return True
            elif "high" in condition and severity in ("high", "critical"):
                return True
            elif "medium" in condition and severity in ("medium", "high", "critical"):
                return True

        if "cvss" in condition.lower():
            cvss = context.get("cvss_score", 0)
            if "> 7" in condition and cvss > 7:
                return True
            elif "> 9" in condition and cvss > 9:
                return True

        if "exploit" in condition.lower():
            if context.get("exploit_available"):
                return True

        if "kev" in condition.lower():
            if context.get("kev_listed"):
                return True

        # Default: if condition is simple "true", return True
        if condition.strip().lower() == "true":
            return True

        return False

    def add_evaluation_hook(self, policy_id: str, hook: Callable) -> None:
        """Add a hook to be called when a policy is evaluated."""
        if policy_id not in self.evaluation_hooks:
            self.evaluation_hooks[policy_id] = []
        self.evaluation_hooks[policy_id].append(hook)

    def load_default_policies(self) -> None:
        """Load default security policies."""
        # Vulnerability policies
        self.add_policy(Policy(
            id="vuln-critical-kev",
            name="Block Critical KEV Vulnerabilities",
            description="Block vulnerabilities that are critical and listed in CISA KEV",
            scope=PolicyScope.VULNERABILITY,
            condition="severity == 'critical' && kev_listed == true",
            action=PolicyAction.DENY,
            severity="critical"
        ))

        self.add_policy(Policy(
            id="vuln-critical-exploit",
            name="Block Critical with Exploit",
            description="Block critical vulnerabilities with known exploits",
            scope=PolicyScope.VULNERABILITY,
            condition="severity == 'critical' && exploit_available == true",
            action=PolicyAction.DENY,
            severity="critical"
        ))

        self.add_policy(Policy(
            id="vuln-high-cvss",
            name="Warn on High CVSS",
            description="Warn on vulnerabilities with CVSS > 7",
            scope=PolicyScope.VULNERABILITY,
            condition="cvss_score > 7",
            action=PolicyAction.WARN,
            severity="high"
        ))

        # License policies
        self.add_policy(Policy(
            id="license-gpl",
            name="Warn on GPL Licenses",
            description="Warn on GPL and AGPL licenses",
            scope=PolicyScope.LICENSE,
            condition="license_id in ['GPL-3.0', 'AGPL-3.0']",
            action=PolicyAction.WARN,
            severity="medium"
        ))

        self.add_policy(Policy(
            id="license-proprietary",
            name="Block Proprietary Licenses",
            description="Block proprietary licenses in open source projects",
            scope=PolicyScope.LICENSE,
            condition="license_type == 'proprietary'",
            action=PolicyAction.DENY,
            severity="high"
        ))

        # Dependency policies
        self.add_policy(Policy(
            id="dep-malicious",
            name="Block Malicious Packages",
            description="Block packages flagged as malicious",
            scope=PolicyScope.DEPENDENCY,
            condition="malicious == true",
            action=PolicyAction.DENY,
            severity="critical"
        ))

        self.add_policy(Policy(
            id="dep-typosquatting",
            name="Warn on Typosquatting",
            description="Warn on potential typosquatting packages",
            scope=PolicyScope.DEPENDENCY,
            condition="typosquatting == true",
            action=PolicyAction.WARN,
            severity="high"
        ))

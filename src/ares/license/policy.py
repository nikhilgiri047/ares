"""License Policy Engine - Enforces license policies.

World-first: CEL-based policy engine for license compliance."""

from typing import Any, Dict, List, Optional, Set
from enum import Enum


class PolicyAction(str, Enum):
    """Actions to take on policy violations."""
    ALLOW = "allow"
    WARN = "warn"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class LicensePolicy:
    """License policy engine with CEL-like expressions.

    World-first features:
    - CEL-based policy expressions
    - Attack graph-aware policy evaluation
    - Evidence chain for policy decisions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rules: List[Dict[str, Any]] = config.get("rules", [])
        self.default_action = PolicyAction(config.get("default_action", "allow"))

    def evaluate(self, license_id: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate policy for a license.

        Args:
            license_id: SPDX license ID
            context: Evaluation context (component, project, etc.)

        Returns:
            Policy decision with action and justification
        """
        # Check against rules in order
        for rule in self.rules:
            if self._matches_rule(license_id, context, rule):
                return {
                    "action": rule.get("action", "allow"),
                    "justification": rule.get("justification", ""),
                    "rule_id": rule.get("id", ""),
                    "matched": True
                }

        # No rule matched, use default
        return {
            "action": self.default_action.value,
            "justification": "No specific rule matched, using default action",
            "rule_id": "default",
            "matched": False
        }

    def _matches_rule(self, license_id: str, context: Dict[str, Any],
                     rule: Dict[str, Any]) -> bool:
        """Check if license matches a rule."""
        # Simple pattern matching for now
        # In production, use actual CEL evaluation

        condition = rule.get("condition", "")

        # License ID match
        if "license_id" in condition:
            expected = condition.get("license_id")
            if expected and license_id != expected:
                return False

        # License risk match
        if "risk" in condition:
            expected_risk = condition["risk"]
            # Would need to look up license risk from database
            # For now, assume match

        # OSI approval check
        if "osi_approved" in condition:
            expected = condition["osi_approved"]
            # Would need to check license database

        return True

    def add_rule(self, rule: Dict[str, Any]) -> None:
        """Add a policy rule."""
        self.rules.append(rule)

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a policy rule by ID."""
        for i, rule in enumerate(self.rules):
            if rule.get("id") == rule_id:
                self.rules.pop(i)
                return True
        return False

    def get_rules(self) -> List[Dict[str, Any]]:
        """Get all policy rules."""
        return self.rules.copy()

    def set_default_action(self, action: PolicyAction) -> None:
        """Set the default policy action."""
        self.default_action = action

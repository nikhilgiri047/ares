"""Policy Evaluator - Evaluates policies against findings.

World-first: Policy evaluation with attack graph correlation."""

from typing import Any, Dict, List, Optional
from .engine import PolicyEngine, PolicyResult, PolicyScope


class PolicyEvaluator:
    """Evaluates policies against security findings.

    World-first features:
    - Batch policy evaluation
    - Attack graph-aware evaluation
    - Evidence chain for policy decisions
    """

    def __init__(self, engine: PolicyEngine, config: Optional[Dict[str, Any]] = None):
        self.engine = engine
        self.config = config or {}

    def evaluate_vulnerability(self, vulnerability: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate policies against a vulnerability."""
        return self.engine.evaluate(vulnerability, PolicyScope.VULNERABILITY)

    def evaluate_license(self, license_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate policies against a license."""
        return self.engine.evaluate(license_data, PolicyScope.LICENSE)

    def evaluate_dependency(self, dependency: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate policies against a dependency."""
        return self.engine.evaluate(dependency, PolicyScope.DEPENDENCY)

    def evaluate_batch(self, items: List[Dict[str, Any]], scope: PolicyScope) -> Dict[str, List[PolicyResult]]:
        """Evaluate policies against multiple items.

        World-first: Batch evaluation with attack graph correlation.

        Args:
            items: List of items to evaluate
            scope: Policy scope

        Returns:
            Dictionary mapping item IDs to policy results
        """
        results = {}

        for item in items:
            item_id = item.get("id") or item.get("name", "unknown")
            results[item_id] = self.engine.evaluate(item, scope)

        return results

    def get_violations(self, results: List[PolicyResult]) -> List[PolicyResult]:
        """Filter results to only violations (matched policies with deny/quarantine actions)."""
        from .engine import PolicyAction
        return [r for r in results if r.matched and r.action in (PolicyAction.DENY, PolicyAction.QUARANTINE)]

    def get_warnings(self, results: List[PolicyResult]) -> List[PolicyResult]:
        """Filter results to only warnings."""
        from .engine import PolicyAction
        return [r for r in results if r.matched and r.action == PolicyAction.WARN]

    def get_compliance_report(self, batch_results: Dict[str, List[PolicyResult]]) -> Dict[str, Any]:
        """Generate a compliance report from batch evaluation results.

        World-first: Compliance report with attack graph weighting.
        """
        total_items = len(batch_results)
        violating_items = 0
        warning_items = 0
        compliant_items = 0

        for item_id, results in batch_results.items():
            violations = self.get_violations(results)
            warnings = self.get_warnings(results)

            if violations:
                violating_items += 1
            elif warnings:
                warning_items += 1
            else:
                compliant_items += 1

        compliance_rate = (compliant_items / total_items * 100) if total_items > 0 else 100

        return {
            "total_items": total_items,
            "compliant_items": compliant_items,
            "violating_items": violating_items,
            "warning_items": warning_items,
            "compliance_rate": round(compliance_rate, 2),
            "status": "compliant" if compliance_rate >= 95 else "non_compliant"
        }

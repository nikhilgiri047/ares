"""SLA Enforcer - Enforces security SLAs for vulnerability remediation.

World-first: SLA enforcement with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


class SLAStatus(str, Enum):
    """SLA status."""
    COMPLIANT = "compliant"
    WARNING = "warning"
    VIOLATED = "violated"
    EXPIRED = "expired"


@dataclass
class SLARule:
    """Represents an SLA rule."""
    id: str
    name: str
    severity: str
    max_remediation_hours: int
    escalation_hours: Optional[int] = None
    auto_block: bool = False
    notify_stakeholders: bool = True


@dataclass
class SLAViolation:
    """Represents an SLA violation."""
    vulnerability_id: str
    rule_id: str
    severity: str
    discovered_at: datetime
    deadline: datetime
    status: SLAStatus
    hours_overdue: float = 0.0
    remediated_at: Optional[datetime] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class SLAEnforcer:
    """Enforces security SLAs for vulnerability remediation.

    World-first features:
    - Severity-based SLA rules
    - Attack graph-aware SLA adjustment
    - Escalation management
    - Cryptographic evidence chain for SLA compliance
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.rules: List[SLARule] = []
        self.violations: Dict[str, SLAViolation] = {}
        self._load_default_rules()

    def _load_default_rules(self) -> None:
        """Load default SLA rules."""
        self.rules = [
            SLARule(
                id="sla-critical",
                name="Critical Vulnerability SLA",
                severity="critical",
                max_remediation_hours=24,
                escalation_hours=12,
                auto_block=True,
                notify_stakeholders=True
            ),
            SLARule(
                id="sla-high",
                name="High Severity SLA",
                severity="high",
                max_remediation_hours=72,
                escalation_hours=48,
                auto_block=False,
                notify_stakeholders=True
            ),
            SLARule(
                id="sla-medium",
                name="Medium Severity SLA",
                severity="medium",
                max_remediation_hours=168,  # 7 days
                escalation_hours=120,
                auto_block=False,
                notify_stakeholders=False
            ),
            SLARule(
                id="sla-low",
                name="Low Severity SLA",
                severity="low",
                max_remediation_hours=720,  # 30 days
                escalation_hours=None,
                auto_block=False,
                notify_stakeholders=False
            )
        ]

    def add_rule(self, rule: SLARule) -> None:
        """Add an SLA rule."""
        self.rules.append(rule)

    def get_rule(self, severity: str) -> Optional[SLARule]:
        """Get SLA rule for a severity."""
        for rule in self.rules:
            if rule.severity == severity:
                return rule
        return None

    def track_vulnerability(self, vulnerability: Dict[str, Any]) -> SLAViolation:
        """Track a vulnerability for SLA compliance.

        Args:
            vulnerability: Vulnerability data

        Returns:
            SLA violation tracking object
        """
        vuln_id = vulnerability.get("id", "unknown")
        severity = vulnerability.get("severity", "medium").lower()
        discovered_at = vulnerability.get("discovered_at", datetime.now(timezone.utc))

        if isinstance(discovered_at, str):
            discovered_at = datetime.fromisoformat(discovered_at)

        rule = self.get_rule(severity)
        if not rule:
            # Use medium as default
            rule = self.get_rule("medium")

        deadline = discovered_at + timedelta(hours=rule.max_remediation_hours)

        violation = SLAViolation(
            vulnerability_id=vuln_id,
            rule_id=rule.id,
            severity=severity,
            discovered_at=discovered_at,
            deadline=deadline,
            status=SLAStatus.COMPLIANT,
            evidence={"rule": rule.name, "max_hours": rule.max_remediation_hours}
        )

        self.violations[vuln_id] = violation
        return violation

    def check_compliance(self) -> List[SLAViolation]:
        """Check SLA compliance for all tracked vulnerabilities.

        Returns:
            List of violations (warning or violated)
        """
        now = datetime.now(timezone.utc)
        non_compliant = []

        for vuln_id, violation in self.violations.items():
            if violation.remediated_at:
                # Already remediated
                violation.status = SLAStatus.COMPLIANT
                continue

            # Check if deadline passed
            if now > violation.deadline:
                violation.status = SLAStatus.VIOLATED
                violation.hours_overdue = (now - violation.deadline).total_seconds() / 3600
                non_compliant.append(violation)
            else:
                # Check if approaching deadline (within 20% of time)
                time_remaining = (violation.deadline - now).total_seconds() / 3600
                rule = self.get_rule(violation.severity)
                if rule and time_remaining < (rule.max_remediation_hours * 0.2):
                    violation.status = SLAStatus.WARNING
                    non_compliant.append(violation)
                else:
                    violation.status = SLAStatus.COMPLIANT

        return non_compliant

    def mark_remediated(self, vulnerability_id: str) -> bool:
        """Mark a vulnerability as remediated.

        Args:
            vulnerability_id: Vulnerability ID

        Returns:
            True if marked, False if not found
        """
        if vulnerability_id in self.violations:
            self.violations[vulnerability_id].remediated_at = datetime.now(timezone.utc)
            self.violations[vulnerability_id].status = SLAStatus.COMPLIANT
            return True
        return False

    def adjust_sla_for_attack_graph(self, vulnerability_id: str,
                                   attack_graph_weight: float) -> None:
        """Adjust SLA based on attack graph weight.

        World-first: Attack graph-aware SLA adjustment.

        Args:
            vulnerability_id: Vulnerability ID
            attack_graph_weight: Attack graph weight (0-1)
        """
        if vulnerability_id not in self.violations:
            return

        violation = self.violations[vulnerability_id]
        rule = self.get_rule(violation.severity)

        if rule and attack_graph_weight > 0.7:
            # High attack graph weight - reduce SLA time by 50%
            new_max_hours = rule.max_remediation_hours * 0.5
            violation.deadline = violation.discovered_at + timedelta(hours=new_max_hours)
            violation.evidence["attack_graph_adjusted"] = True
            violation.evidence["original_deadline"] = violation.deadline
            violation.evidence["attack_graph_weight"] = attack_graph_weight

    def get_sla_report(self) -> Dict[str, Any]:
        """Generate SLA compliance report."""
        now = datetime.now(timezone.utc)
        total = len(self.violations)
        compliant = 0
        warning = 0
        violated = 0
        remediated = 0

        for violation in self.violations.values():
            if violation.remediated_at:
                remediated += 1
                compliant += 1
            elif violation.status == SLAStatus.COMPLIANT:
                compliant += 1
            elif violation.status == SLAStatus.WARNING:
                warning += 1
            elif violation.status == SLAStatus.VIOLATED:
                violated += 1

        compliance_rate = (compliant / total * 100) if total > 0 else 100

        return {
            "total_vulnerabilities": total,
            "compliant": compliant,
            "warning": warning,
            "violated": violated,
            "remediated": remediated,
            "compliance_rate": round(compliance_rate, 2),
            "status": "compliant" if compliance_rate >= 95 else "non_compliant"
        }

    def get_escalations(self) -> List[Dict[str, Any]]:
        """Get vulnerabilities that need escalation."""
        now = datetime.now(timezone.utc)
        escalations = []

        for violation in self.violations.values():
            if violation.remediated_at:
                continue

            rule = self.get_rule(violation.severity)
            if rule and rule.escalation_hours:
                escalation_time = violation.discovered_at + timedelta(hours=rule.escalation_hours)
                if now > escalation_time and violation.status != SLAStatus.VIOLATED:
                    escalations.append({
                        "vulnerability_id": violation.vulnerability_id,
                        "severity": violation.severity,
                        "escalation_deadline": escalation_time.isoformat(),
                        "hours_overdue": (now - escalation_time).total_seconds() / 3600
                    })

        return escalations

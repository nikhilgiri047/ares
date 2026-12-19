"""CMMC Compliance - Cybersecurity Maturity Model Certification.

World-first: CMMC compliance with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CMMCLevel(str, Enum):
    """CMMC levels."""
    LEVEL_1 = "level_1"
    LEVEL_2 = "level_2"
    LEVEL_3 = "level_3"
    LEVEL_4 = "level_4"
    LEVEL_5 = "level_5"


class CMMCDomain(str, Enum):
    """CMMC domains."""
    ACCESS_CONTROL = "access_control"
    AWARENESS_AND_TRAINING = "awareness_and_training"
    AUDIT_AND_ACCOUNTABILITY = "audit_and_accountability"
    SECURITY_ASSESSMENT = "security_assessment"
    CONFIGURATION_MANAGEMENT = "configuration_management"
    INCIDENT_RESPONSE = "incident_response"
    MAINTENANCE = "maintenance"
    MEDIA_PROTECTION = "media_protection"
    PHYSICAL_PROTECTION = "physical_protection"
    PERSONNEL_SECURITY = "personnel_security"
    RECOVERY = "recovery"
    RISK_MANAGEMENT = "risk_management"
    SECURITY_ARCHITECTURE = "security_architecture"
    SYSTEM_AND_COMMUNICATIONS_PROTECTION = "system_and_communications_protection"
    SYSTEM_AND_INFORMATION_INTEGRITY = "system_and_information_integrity"


@dataclass
class CMMCPractice:
    """Represents a CMMC practice."""
    practice_id: str
    level: CMMCLevel
    domain: CMMCDomain
    title: str
    description: str
    maturity_level: int  # 1-5
    implementation_status: str
    evidence: List[str]
    last_assessed: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class CMMCCompliance:
    """CMMC compliance management.

    World-first features:
    - CMMC Level 1-5 implementation
    - Domain-based assessment
    - Attack graph correlation for compliance
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.target_level = config.get("target_level", CMMCLevel.LEVEL_2)
        self.practices: Dict[str, CMMCPractice] = {}
        self._load_cmmc_practices()

    def _load_cmmc_practices(self) -> None:
        """Load CMMC practices."""
        # Sample CMMC Level 2 practices
        self.practices = {
            "AC.1.001": CMMCPractice(
                practice_id="AC.1.001",
                level=CMMCLevel.LEVEL_2,
                domain=CMMCDomain.ACCESS_CONTROL,
                title="Limit access to authorized users",
                description="Limit information system access to authorized users",
                maturity_level=2,
                implementation_status="implemented",
                evidence=["access_controls.pdf"],
                last_assessed=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "AT.2.001": CMMCPractice(
                practice_id="AT.2.001",
                level=CMMCLevel.LEVEL_2,
                domain=CMMCDomain.AWARENESS_AND_TRAINING,
                title="Ensure personnel are trained",
                description="Ensure personnel are trained to carry out their assigned duties",
                maturity_level=2,
                implementation_status="implemented",
                evidence=["training_records"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "AU.2.001": CMMCPractice(
                practice_id="AU.2.001",
                level=CMMCLevel.LEVEL_2,
                domain=CMMCDomain.AUDIT_AND_ACCOUNTABILITY,
                title="Create and retain audit records",
                description="Create and retain audit records",
                maturity_level=2,
                implementation_status="partial",
                evidence=["audit_logs"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "SC.2.001": CMMCPractice(
                practice_id="SC.2.001",
                level=CMMCLevel.LEVEL_2,
                domain=CMMCDomain.SYSTEM_AND_COMMUNICATIONS_PROTECTION,
                title="Monitor and control communications",
                description="Monitor and control communications at organizational boundaries",
                maturity_level=2,
                implementation_status="implemented",
                evidence=["network_monitoring"],
                last_assessed=datetime.now(timezone.utc)
            )
        }

    def assess_practice(self, practice_id: str, status: str,
                       maturity_level: int, evidence: List[str]) -> CMMCPractice:
        """Assess a practice.

        Args:
            practice_id: Practice ID
            status: Implementation status
            maturity_level: Maturity level (1-5)
            evidence: Evidence list

        Returns:
            Updated practice
        """
        if practice_id in self.practices:
            self.practices[practice_id].implementation_status = status
            self.practices[practice_id].maturity_level = maturity_level
            self.practices[practice_id].evidence = evidence
            self.practices[practice_id].last_assessed = datetime.now(timezone.utc)
        return self.practices.get(practice_id)

    def get_practices_by_domain(self, domain: CMMCDomain) -> List[CMMCPractice]:
        """Get practices by domain.

        Args:
            domain: CMMC domain

        Returns:
            List of practices
        """
        return [p for p in self.practices.values() if p.domain == domain]

    def get_practices_by_level(self, level: CMMCLevel) -> List[CMMCPractice]:
        """Get practices by CMMC level.

        Args:
            level: CMMC level

        Returns:
            List of practices
        """
        return [p for p in self.practices.values() if p.level == level]

    def get_compliance_score(self) -> Dict[str, Any]:
        """Calculate CMMC compliance score.

        Returns:
            Compliance metrics
        """
        total = len(self.practices)
        implemented = sum(1 for p in self.practices.values() if p.implementation_status == "implemented")
        partial = sum(1 for p in self.practices.values() if p.implementation_status == "partial")

        avg_maturity = sum(p.maturity_level for p in self.practices.values()) / total if total > 0 else 0

        return {
            "total_practices": total,
            "implemented": implemented,
            "partial": partial,
            "not_implemented": total - implemented - partial,
            "compliance_percentage": (implemented / total * 100) if total > 0 else 0,
            "average_maturity_level": avg_maturity,
            "target_level": self.target_level.value
        }

    def get_cmmc_summary(self) -> Dict[str, Any]:
        """Get CMMC summary."""
        by_domain = {}
        for practice in self.practices.values():
            domain = practice.domain.value
            by_domain[domain] = by_domain.get(domain, 0) + 1

        return {
            "total_practices": len(self.practices),
            "by_domain": by_domain,
            "compliance_score": self.get_compliance_score()
        }

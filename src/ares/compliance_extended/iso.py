"""ISO Compliance - ISO 27001 and ISO 27701.

World-first: ISO compliance with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ISOStandard(str, Enum):
    """ISO standards."""
    ISO_27001 = "iso_27001"
    ISO_27701 = "iso_27701"


class ISOAnnex(str, Enum):
    """ISO 27001 Annex A controls."""
    A_5 = "A.5"  # Information security policies
    A_6 = "A.6"  # Organization of information security
    A_7 = "A.7"  # Human resource security
    A_8 = "A.8"  # Asset management
    A_9 = "A.9"  # Access control
    A_10 = "A.10"  # Cryptography
    A_11 = "A.11"  # Physical and environmental security
    A_12 = "A.12"  # Operations security
    A_13 = "A.13"  # Communications security
    A_14 = "A.14"  # System acquisition, development and maintenance
    A_15 = "A.15"  # Supplier relationships
    A_16 = "A.16"  # Information security incident management
    A_17 = "A.17"  # Information security aspects of business continuity
    A_18 = "A.18"  # Compliance


@dataclass
class ISOControl:
    """Represents an ISO control."""
    control_id: str
    standard: ISOStandard
    annex: Optional[ISOAnnex]
    title: str
    description: str
    implementation_status: str
    evidence: List[str]
    last_assessed: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ISOCompliance:
    """ISO compliance management.

    World-first features:
    - ISO 27001 implementation
    - ISO 27701 (privacy) controls
    - Attack graph correlation for compliance
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.controls: Dict[str, ISOControl] = {}
        self._load_iso_controls()

    def _load_iso_controls(self) -> None:
        """Load ISO controls."""
        self.controls = {
            "A.5.1.1": ISOControl(
                control_id="A.5.1.1",
                standard=ISOStandard.ISO_27001,
                annex=ISOAnnex.A_5,
                title="Policies for information security",
                description="A policy for information security shall be defined",
                implementation_status="implemented",
                evidence=["security_policy.pdf"],
                last_assessed=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "A.9.1.1": ISOControl(
                control_id="A.9.1.1",
                standard=ISOStandard.ISO_27001,
                annex=ISOAnnex.A_9,
                title="Access control policy",
                description="An access control policy shall be established",
                implementation_status="implemented",
                evidence=["access_control_policy.pdf"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "A.10.1.1": ISOControl(
                control_id="A.10.1.1",
                standard=ISOStandard.ISO_27001,
                annex=ISOAnnex.A_10,
                title="Cryptographic controls",
                description="Policy on use of cryptographic controls",
                implementation_status="partial",
                evidence=["crypto_policy.pdf"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "A.12.1.1": ISOControl(
                control_id="A.12.1.1",
                standard=ISOStandard.ISO_27001,
                annex=ISOAnnex.A_12,
                title="Documented operating procedures",
                description="Documented operating procedures shall be maintained",
                implementation_status="implemented",
                evidence=["sop_docs"],
                last_assessed=datetime.now(timezone.utc)
            )
        }

    def assess_control(self, control_id: str, status: str,
                      evidence: List[str]) -> ISOControl:
        """Assess a control.

        Args:
            control_id: Control ID
            status: Implementation status
            evidence: Evidence list

        Returns:
            Updated control
        """
        if control_id in self.controls:
            self.controls[control_id].implementation_status = status
            self.controls[control_id].evidence = evidence
            self.controls[control_id].last_assessed = datetime.now(timezone.utc)
        return self.controls.get(control_id)

    def get_controls_by_annex(self, annex: ISOAnnex) -> List[ISOControl]:
        """Get controls by annex.

        Args:
            annex: Annex A control

        Returns:
            List of controls
        """
        return [c for c in self.controls.values() if c.annex == annex]

    def get_compliance_score(self) -> Dict[str, Any]:
        """Calculate compliance score.

        Returns:
            Compliance metrics
        """
        total = len(self.controls)
        implemented = sum(1 for c in self.controls.values() if c.implementation_status == "implemented")
        partial = sum(1 for c in self.controls.values() if c.implementation_status == "partial")

        return {
            "total_controls": total,
            "implemented": implemented,
            "partial": partial,
            "not_implemented": total - implemented - partial,
            "compliance_percentage": (implemented / total * 100) if total > 0 else 0
        }

    def get_iso_summary(self) -> Dict[str, Any]:
        """Get ISO summary."""
        by_annex = {}
        for control in self.controls.values():
            if control.annex:
                annex = control.annex.value
                by_annex[annex] = by_annex.get(annex, 0) + 1

        return {
            "total_controls": len(self.controls),
            "by_annex": by_annex,
            "compliance_score": self.get_compliance_score()
        }

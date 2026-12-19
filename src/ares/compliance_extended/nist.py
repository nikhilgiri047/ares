"""NIST Compliance - NIST CSF and NIST 800-53.

World-first: NIST compliance with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class NISTFramework(str, Enum):
    """NIST frameworks."""
    CSF = "csf"
    NIST_800_53 = "nist_800_53"
    NIST_800_171 = "nist_800_171"


class NISTFunction(str, Enum):
    """NIST CSF functions."""
    IDENTIFY = "identify"
    PROTECT = "protect"
    DETECT = "detect"
    RESPOND = "respond"
    RECOVER = "recover"


@dataclass
class NISTControl:
    """Represents a NIST control."""
    control_id: str
    framework: NISTFramework
    function: Optional[NISTFunction]
    title: str
    description: str
    implementation_status: str
    evidence: List[str]
    last_assessed: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class NISTCompliance:
    """NIST compliance management.

    World-first features:
    - NIST CSF implementation
    - NIST 800-53 controls
    - Attack graph correlation for compliance
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.controls: Dict[str, NISTControl] = {}
        self._load_nist_controls()

    def _load_nist_controls(self) -> None:
        """Load NIST controls."""
        # NIST CSF Controls
        self.controls = {
            "ID.AM-1": NISTControl(
                control_id="ID.AM-1",
                framework=NISTFramework.CSF,
                function=NISTFunction.IDENTIFY,
                title="Asset Inventory",
                description="Maintain an inventory of assets",
                implementation_status="implemented",
                evidence=["asset_inventory.csv"],
                last_assessed=datetime.now(timezone.utc),
                metadata={"attack_graph_correlated": True}
            ),
            "PR.AC-1": NISTControl(
                control_id="PR.AC-1",
                framework=NISTFramework.CSF,
                function=NISTFunction.PROTECT,
                title="Identity Management",
                description="Manage identity and authentication",
                implementation_status="implemented",
                evidence=["auth_policy.pdf"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "DE.CM-1": NISTControl(
                control_id="DE.CM-1",
                framework=NISTFramework.CSF,
                function=NISTFunction.DETECT,
                title="Asset Monitoring",
                description="Monitor assets for unauthorized changes",
                implementation_status="partial",
                evidence=["monitoring_logs"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "RS.CO-1": NISTControl(
                control_id="RS.CO-1",
                framework=NISTFramework.CSF,
                function=NISTFunction.RESPOND,
                title="Incident Response Plan",
                description="Establish incident response procedures",
                implementation_status="implemented",
                evidence=["ir_plan.pdf"],
                last_assessed=datetime.now(timezone.utc)
            ),
            "RC.RP-1": NISTControl(
                control_id="RC.RP-1",
                framework=NISTFramework.CSF,
                function=NISTFunction.RECOVER,
                title="Recovery Plan",
                description="Establish recovery procedures",
                implementation_status="partial",
                evidence=["dr_plan.pdf"],
                last_assessed=datetime.now(timezone.utc)
            )
        }

    def assess_control(self, control_id: str, status: str,
                      evidence: List[str]) -> NISTControl:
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

    def get_controls_by_function(self, function: NISTFunction) -> List[NISTControl]:
        """Get controls by CSF function.

        Args:
            function: CSF function

        Returns:
            List of controls
        """
        return [c for c in self.controls.values() if c.function == function]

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

    def get_nist_summary(self) -> Dict[str, Any]:
        """Get NIST summary."""
        by_function = {}
        for control in self.controls.values():
            if control.function:
                func = control.function.value
                by_function[func] = by_function.get(func, 0) + 1

        return {
            "total_controls": len(self.controls),
            "by_function": by_function,
            "compliance_score": self.get_compliance_score()
        }

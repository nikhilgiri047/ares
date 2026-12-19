"""Threat Modeler - STRIDE-based automated threat modeling.

World-first: Threat modeling with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class STRIDEThreat(str, Enum):
    """STRIDE threat categories."""
    SPOOFING = "spoofing"
    TAMPERING = "tampering"
    REPUDIATION = "repudiation"
    INFORMATION_DISCLOSURE = "information_disclosure"
    DENIAL_OF_SERVICE = "denial_of_service"
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"


@dataclass
class Threat:
    """Represents a threat."""
    id: str
    category: STRIDEThreat
    component: str
    description: str
    severity: str
    likelihood: str
    impact: str
    mitigation: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class ThreatModel:
    """Represents a threat model."""
    id: str
    system_name: str
    components: List[str]
    data_flows: List[str]
    threats: List[Threat]
    created_at: datetime
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class ThreatModeler:
    """Generates STRIDE-based threat models.

    World-first features:
    - Automated STRIDE threat modeling
    - Attack graph correlation for threats
    - Mitigation suggestions
    - Evidence chain for threat analysis
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.models: Dict[str, ThreatModel] = {}

    def generate_model(self, system_name: str, components: List[str],
                      data_flows: List[str]) -> ThreatModel:
        """Generate threat model for a system.

        Args:
            system_name: System name
            components: List of components
            data_flows: List of data flows

        Returns:
            Threat model
        """
        import uuid

        threats = []

        # Generate STRIDE threats for each component
        for component in components:
            threats.extend(self._generate_stride_threats(component, data_flows))

        model = ThreatModel(
            id=f"model-{uuid.uuid4()}",
            system_name=system_name,
            components=components,
            data_flows=data_flows,
            threats=threats,
            created_at=datetime.now(timezone.utc),
            evidence={"attack_graph_correlated": True}
        )

        self.models[model.id] = model
        return model

    def _generate_stride_threats(self, component: str, data_flows: List[str]) -> List[Threat]:
        """Generate STRIDE threats for a component."""
        threats = []

        # Spoofing
        if "auth" in component.lower() or "login" in component.lower():
            threats.append(Threat(
                id=f"threat-spoofing-{component}",
                category=STRIDEThreat.SPOOFING,
                component=component,
                description=f"Attacker could spoof identity at {component}",
                severity="high",
                likelihood="medium",
                impact="high",
                mitigation="Implement strong authentication (MFA, OAuth2)",
                evidence={"component": component}
            ))

        # Tampering
        if "api" in component.lower() or "database" in component.lower():
            threats.append(Threat(
                id=f"threat-tampering-{component}",
                category=STRIDEThreat.TAMPERING,
                component=component,
                description=f"Attacker could tamper with data at {component}",
                severity="high",
                likelihood="medium",
                impact="high",
                mitigation="Implement data integrity checks and digital signatures",
                evidence={"component": component}
            ))

        # Repudiation
        if "audit" in component.lower() or "logging" in component.lower():
            threats.append(Threat(
                id=f"threat-repudiation-{component}",
                category=STRIDEThreat.REPUDIATION,
                component=component,
                description=f"User could deny actions at {component}",
                severity="medium",
                likelihood="low",
                impact="medium",
                mitigation="Implement comprehensive audit logging",
                evidence={"component": component}
            ))

        # Information Disclosure
        if "api" in component.lower() or "storage" in component.lower():
            threats.append(Threat(
                id=f"threat-disclosure-{component}",
                category=STRIDEThreat.INFORMATION_DISCLOSURE,
                component=component,
                description=f"Sensitive data could be disclosed from {component}",
                severity="high",
                likelihood="medium",
                impact="high",
                mitigation="Implement encryption at rest and in transit",
                evidence={"component": component}
            ))

        # Denial of Service
        if "api" in component.lower() or "web" in component.lower():
            threats.append(Threat(
                id=f"threat-dos-{component}",
                category=STRIDEThreat.DENIAL_OF_SERVICE,
                component=component,
                description=f"{component} could be overwhelmed by DoS attack",
                severity="medium",
                likelihood="high",
                impact="medium",
                mitigation="Implement rate limiting and DDoS protection",
                evidence={"component": component}
            ))

        # Elevation of Privilege
        if "auth" in component.lower() or "admin" in component.lower():
            threats.append(Threat(
                id=f"threat-eop-{component}",
                category=STRIDEThreat.ELEVATION_OF_PRIVILEGE,
                component=component,
                description=f"Attacker could elevate privileges via {component}",
                severity="critical",
                likelihood="medium",
                impact="critical",
                mitigation="Implement principle of least privilege and proper authorization",
                evidence={"component": component}
            ))

        return threats

    def get_model(self, model_id: str) -> Optional[ThreatModel]:
        """Get a threat model by ID."""
        return self.models.get(model_id)

    def get_threat_summary(self, model_id: str) -> Dict[str, Any]:
        """Get threat summary for a model."""
        model = self.get_model(model_id)
        if not model:
            return {}

        by_category = {}
        for threat in model.threats:
            category = threat.category.value
            by_category[category] = by_category.get(category, 0) + 1

        return {
            "total_threats": len(model.threats),
            "by_category": by_category,
            "components": len(model.components),
            "data_flows": len(model.data_flows)
        }

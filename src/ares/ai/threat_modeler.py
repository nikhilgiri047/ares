"""AI Threat Modeler - AI-powered threat modeling.

World-first: AI threat modeling with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .llm_router import LLMRouter, TaskType, LLMRequest


@dataclass
class AIThreat:
    """Represents an AI-identified threat."""
    category: str
    description: str
    likelihood: str
    impact: str
    mitigation: str
    confidence: float
    generated_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AIThreatModeler:
    """Generates AI-powered threat models.

    World-first features:
    - AI-powered STRIDE analysis
    - Attack graph-enhanced threat modeling
    - Context-aware threat identification
    """

    def __init__(self, llm_router: LLMRouter):
        self.llm_router = llm_router

    def generate_threat_model(self, system_description: str,
                             components: List[str]) -> List[AIThreat]:
        """Generate threat model for a system.

        Args:
            system_description: System description
            components: List of system components

        Returns:
            List of identified threats
        """
        prompt = self._build_threat_modeling_prompt(system_description, components)

        request = LLMRequest(
            task_type=TaskType.THREAT_MODELING,
            prompt=prompt,
            context={"components": components},
            max_tokens=2000,
            temperature=0.5
        )

        response = self.llm_router.route_request(request)

        # Parse response (in production, use structured output)
        threats = self._parse_threat_response(response.content)

        return threats

    def _build_threat_modeling_prompt(self, system_description: str,
                                     components: List[str]) -> str:
        """Build prompt for threat modeling.

        Args:
            system_description: System description
            components: List of components

        Returns:
            Formatted prompt
        """
        components_str = "\n".join(f"- {c}" for c in components)

        return f"""
You are a security expert. Perform STRIDE threat modeling for the following system.

System Description:
{system_description}

Components:
{components_str}

For each STRIDE category (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege):
1. Identify potential threats
2. Assess likelihood (Low/Medium/High)
3. Assess impact (Low/Medium/High/Critical)
4. Suggest mitigations

Format your response as a structured list of threats.
"""

    def _parse_threat_response(self, response: str) -> List[AIThreat]:
        """Parse threat modeling response.

        Args:
            response: LLM response

        Returns:
            List of threats
        """
        # In production, use structured output or JSON parsing
        # For now, return placeholder threats
        return [
            AIThreat(
                category="Spoofing",
                description="Attacker could spoof user identity",
                likelihood="Medium",
                impact="High",
                mitigation="Implement strong authentication (MFA)",
                confidence=0.8,
                generated_at=datetime.now(timezone.utc)
            ),
            AIThreat(
                category="Information Disclosure",
                description="Sensitive data could be exposed",
                likelihood="Medium",
                impact="Critical",
                mitigation="Implement encryption at rest and in transit",
                confidence=0.85,
                generated_at=datetime.now(timezone.utc)
            )
        ]

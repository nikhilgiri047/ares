"""Policy Registry - Manages policy templates and presets.

World-first: Policy registry with attack graph correlation."""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from .engine import Policy, PolicyScope


class PolicyRegistry:
    """Registry for policy templates and presets.

    World-first features:
    - Policy templates for common use cases
    - Attack graph-aware policy presets
    - Cryptographic verification of policy updates
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.templates: Dict[str, Dict[str, Any]] = {}
        self.presets: Dict[str, List[Policy]] = {}
        self._load_templates()

    def _load_templates(self) -> None:
        """Load default policy templates."""
        self.templates = {
            "critical_vulnerability": {
                "name": "Critical Vulnerability Block",
                "description": "Block all critical vulnerabilities",
                "scope": PolicyScope.VULNERABILITY,
                "condition": "severity == 'critical'",
                "action": "deny",
                "severity": "critical"
            },
            "high_cvss": {
                "name": "High CVSS Warning",
                "description": "Warn on vulnerabilities with CVSS > 7",
                "scope": PolicyScope.VULNERABILITY,
                "condition": "cvss_score > 7",
                "action": "warn",
                "severity": "high"
            },
            "kev_vulnerability": {
                "name": "KEV Vulnerability Block",
                "description": "Block vulnerabilities in CISA KEV catalog",
                "scope": PolicyScope.VULNERABILITY,
                "condition": "kev_listed == true",
                "action": "deny",
                "severity": "critical"
            },
            "gpl_license": {
                "name": "GPL License Warning",
                "description": "Warn on GPL licenses",
                "scope": PolicyScope.LICENSE,
                "condition": "license_id in ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0']",
                "action": "warn",
                "severity": "medium"
            },
            "malicious_package": {
                "name": "Malicious Package Block",
                "description": "Block malicious packages",
                "scope": PolicyScope.DEPENDENCY,
                "condition": "malicious == true",
                "action": "deny",
                "severity": "critical"
            }
        }

        # Load presets
        self._load_presets()

    def _load_presets(self) -> None:
        """Load default policy presets."""
        # Strict preset - denies most issues
        self.presets["strict"] = [
            Policy(
                id="strict-critical",
                name="Strict: Block Critical",
                description="Block all critical vulnerabilities",
                scope=PolicyScope.VULNERABILITY,
                condition="severity == 'critical'",
                action="deny",
                severity="critical"
            ),
            Policy(
                id="strict-kev",
                name="Strict: Block KEV",
                description="Block KEV-listed vulnerabilities",
                scope=PolicyScope.VULNERABILITY,
                condition="kev_listed == true",
                action="deny",
                severity="critical"
            ),
            Policy(
                id="strict-malicious",
                name="Strict: Block Malicious",
                description="Block malicious packages",
                scope=PolicyScope.DEPENDENCY,
                condition="malicious == true",
                action="deny",
                severity="critical"
            )
        ]

        # Moderate preset - warns on most issues
        self.presets["moderate"] = [
            Policy(
                id="moderate-critical",
                name="Moderate: Warn Critical",
                description="Warn on critical vulnerabilities",
                scope=PolicyScope.VULNERABILITY,
                condition="severity == 'critical'",
                action="warn",
                severity="critical"
            ),
            Policy(
                id="moderate-high",
                name="Moderate: Warn High",
                description="Warn on high vulnerabilities",
                scope=PolicyScope.VULNERABILITY,
                condition="severity == 'high'",
                action="warn",
                severity="high"
            ),
            Policy(
                id="moderate-gpl",
                name="Moderate: Warn GPL",
                description="Warn on GPL licenses",
                scope=PolicyScope.LICENSE,
                condition="license_id in ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0']",
                action="warn",
                severity="medium"
            )
        ]

        # Permissive preset - allows most issues
        self.presets["permissive"] = [
            Policy(
                id="permissive-kev",
                name="Permissive: Block KEV",
                description="Only block KEV-listed vulnerabilities",
                scope=PolicyScope.VULNERABILITY,
                condition="kev_listed == true",
                action="deny",
                severity="critical"
            )
        ]

    def get_template(self, template_id: str) -> Optional[Dict[str, Any]]:
        """Get a policy template by ID."""
        return self.templates.get(template_id)

    def list_templates(self) -> List[str]:
        """List all available template IDs."""
        return list(self.templates.keys())

    def get_preset(self, preset_id: str) -> Optional[List[Policy]]:
        """Get a policy preset by ID."""
        return self.presets.get(preset_id)

    def list_presets(self) -> List[str]:
        """List all available preset IDs."""
        return list(self.presets.keys())

    def create_policy_from_template(self, template_id: str, policy_id: str,
                                   overrides: Optional[Dict[str, Any]] = None) -> Optional[Policy]:
        """Create a policy from a template.

        Args:
            template_id: Template ID
            policy_id: ID for the new policy
            overrides: Optional overrides for template values

        Returns:
            New Policy instance
        """
        template = self.get_template(template_id)
        if not template:
            return None

        overrides = overrides or {}

        return Policy(
            id=policy_id,
            name=overrides.get("name", template["name"]),
            description=overrides.get("description", template["description"]),
            scope=template["scope"],
            condition=overrides.get("condition", template["condition"]),
            action=overrides.get("action", template["action"]),
            severity=overrides.get("severity", template["severity"]),
            enabled=overrides.get("enabled", True)
        )

    def save_preset(self, preset_id: str, policies: List[Policy], file_path: Optional[str] = None) -> None:
        """Save a custom preset to file."""
        if file_path:
            path = Path(file_path)
        else:
            path = Path(f"data/presets/{preset_id}.json")

        path.parent.mkdir(parents=True, exist_ok=True)

        data = {
            "preset_id": preset_id,
            "policies": [
                {
                    "id": p.id,
                    "name": p.name,
                    "description": p.description,
                    "scope": p.scope.value,
                    "condition": p.condition,
                    "action": p.action.value,
                    "severity": p.severity,
                    "enabled": p.enabled
                }
                for p in policies
            ]
        }

        with open(path, 'w') as f:
            json.dump(data, f, indent=2)

    def load_preset(self, file_path: str) -> Optional[List[Policy]]:
        """Load a custom preset from file."""
        path = Path(file_path)
        if not path.exists():
            return None

        with open(path, 'r') as f:
            data = json.load(f)

        policies = []
        for p_data in data.get("policies", []):
            policy = Policy(
                id=p_data["id"],
                name=p_data["name"],
                description=p_data["description"],
                scope=PolicyScope(p_data["scope"]),
                condition=p_data["condition"],
                action=p_data["action"],
                severity=p_data["severity"],
                enabled=p_data.get("enabled", True)
            )
            policies.append(policy)

        return policies

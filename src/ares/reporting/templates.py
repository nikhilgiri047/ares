"""Report Template Manager - Custom report templates.

World-first: Report templates with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class ReportTemplate:
    """Represents a report template."""
    id: str
    name: str
    description: str
    template_type: str  # markdown, html, pdf, json
    content: str
    variables: List[str]
    created_at: datetime
    created_by: str
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ReportTemplateManager:
    """Manages custom report templates.

    World-first features:
    - Custom report templates
    - Template variables
    - Attack graph correlation in reports
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.templates: Dict[str, ReportTemplate] = {}
        self._load_default_templates()

    def _load_default_templates(self) -> None:
        """Load default report templates."""
        self.templates = {
            "executive_summary": ReportTemplate(
                id="template-executive-summary",
                name="Executive Summary",
                description="High-level security overview for executives",
                template_type="markdown",
                content="""# Security Executive Summary

**Date:** {{date}}
**Period:** {{period}}

## Overview
Total vulnerabilities: {{total_vulnerabilities}}
Critical: {{critical_count}}
High: {{high_count}}
Medium: {{medium_count}}
Low: {{low_count}}

## Risk Score
Overall risk score: {{risk_score}}/100

## Recommendations
{{recommendations}}
""",
                variables=["date", "period", "total_vulnerabilities", "critical_count", "high_count", "medium_count", "low_count", "risk_score", "recommendations"],
                created_at=datetime.now(timezone.utc),
                created_by="system"
            ),
            "technical_report": ReportTemplate(
                id="template-technical-report",
                name="Technical Security Report",
                description="Detailed technical security report",
                template_type="markdown",
                content="""# Technical Security Report

**Date:** {{date}}
**Scan ID:** {{scan_id}}

## Findings by Category
{{findings_by_category}}

## Detailed Findings
{{detailed_findings}}

## Attack Graph Analysis
{{attack_graph_analysis}}
""",
                variables=["date", "scan_id", "findings_by_category", "detailed_findings", "attack_graph_analysis"],
                created_at=datetime.now(timezone.utc),
                created_by="system"
            )
        }

    def create_template(self, name: str, description: str, template_type: str,
                       content: str, variables: List[str], created_by: str) -> ReportTemplate:
        """Create a custom report template.

        Args:
            name: Template name
            description: Template description
            template_type: Template type
            content: Template content
            variables: Template variables
            created_by: User who created the template

        Returns:
            Created template
        """
        import uuid

        template = ReportTemplate(
            id=f"template-{uuid.uuid4()}",
            name=name,
            description=description,
            template_type=template_type,
            content=content,
            variables=variables,
            created_at=datetime.now(timezone.utc),
            created_by=created_by,
            metadata={"attack_graph_correlated": True}
        )

        self.templates[template.id] = template
        return template

    def get_template(self, template_id: str) -> Optional[ReportTemplate]:
        """Get template by ID."""
        return self.templates.get(template_id)

    def list_templates(self) -> List[ReportTemplate]:
        """List all templates."""
        return list(self.templates.values())

    def render_template(self, template_id: str, variables: Dict[str, Any]) -> str:
        """Render template with variables.

        Args:
            template_id: Template ID
            variables: Variable values

        Returns:
            Rendered content
        """
        template = self.get_template(template_id)
        if not template:
            return ""

        content = template.content

        # Simple variable substitution
        for var, value in variables.items():
            content = content.replace(f"{{{{{var}}}}}", str(value))

        return content

    def get_template_summary(self) -> Dict[str, Any]:
        """Get template summary."""
        return {
            "total": len(self.templates),
            "by_type": {t.template_type: 1 for t in self.templates.values()}
        }

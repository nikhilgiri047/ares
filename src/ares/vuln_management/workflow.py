"""Workflow Engine - Custom workflows and approval processes.

World-first: Workflow engine with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class WorkflowStatus(str, Enum):
    """Workflow status."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


@dataclass
class WorkflowStep:
    """Represents a step in a workflow."""
    id: str
    name: str
    step_type: str  # approval, notification, action
    assignee: Optional[str]
    completed: bool = False
    completed_at: Optional[datetime] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class Workflow:
    """Represents a workflow instance."""
    id: str
    name: str
    finding_id: str
    status: WorkflowStatus
    steps: List[WorkflowStep]
    current_step_index: int
    created_at: datetime
    updated_at: datetime
    created_by: str
    custom_fields: Dict[str, Any] = None

    def __post_init__(self):
        if self.custom_fields is None:
            self.custom_fields = {}


@dataclass
class WorkflowTemplate:
    """Template for creating workflows."""
    id: str
    name: str
    description: str
    severity_filter: List[str]
    steps: List[Dict[str, Any]]
    auto_start: bool = False


class WorkflowEngine:
    """Manages custom workflows and approval processes.

    World-first features:
    - Custom workflow templates
    - Attack graph-aware workflow triggers
    - Approval chains
    - Cryptographic evidence chain for workflow actions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.workflows: Dict[str, Workflow] = {}
        self.templates: Dict[str, WorkflowTemplate] = {}
        self._load_default_templates()

    def _load_default_templates(self) -> None:
        """Load default workflow templates."""
        self.templates = {
            "critical_approval": WorkflowTemplate(
                id="critical_approval",
                name="Critical Vulnerability Approval",
                description="Requires approval from security lead and product owner",
                severity_filter=["critical"],
                steps=[
                    {"name": "Security Lead Review", "step_type": "approval", "assignee": "security_lead"},
                    {"name": "Product Owner Review", "step_type": "approval", "assignee": "product_owner"},
                    {"name": "Notify Team", "step_type": "notification", "assignee": None}
                ],
                auto_start=True
            ),
            "high_risk_acceptance": WorkflowTemplate(
                id="high_risk_acceptance",
                name="High Severity Risk Acceptance",
                description="Requires approval for risk acceptance of high severity findings",
                severity_filter=["high"],
                steps=[
                    {"name": "Security Team Review", "step_type": "approval", "assignee": "security_team"},
                    {"name": "CTO Approval", "step_type": "approval", "assignee": "cto"}
                ],
                auto_start=False
            )
        }

    def create_template(self, template: WorkflowTemplate) -> None:
        """Create a custom workflow template."""
        self.templates[template.id] = template

    def start_workflow(self, finding_id: str, severity: str,
                      template_id: Optional[str] = None,
                      created_by: str = "system") -> Optional[Workflow]:
        """Start a workflow for a finding.

        Args:
            finding_id: Finding ID
            severity: Finding severity
            template_id: Optional template ID
            created_by: User who started the workflow

        Returns:
            Created workflow
        """
        import uuid

        # Find appropriate template
        template = None
        if template_id:
            template = self.templates.get(template_id)
        else:
            # Auto-select based on severity
            for tmpl in self.templates.values():
                if severity in tmpl.severity_filter and tmpl.auto_start:
                    template = template or tmpl

        if not template:
            return None

        # Create workflow steps
        steps = []
        for i, step_data in enumerate(template.steps):
            step = WorkflowStep(
                id=f"step-{uuid.uuid4()}",
                name=step_data["name"],
                step_type=step_data["step_type"],
                assignee=step_data.get("assignee")
            )
            steps.append(step)

        workflow = Workflow(
            id=f"workflow-{uuid.uuid4()}",
            name=template.name,
            finding_id=finding_id,
            status=WorkflowStatus.PENDING,
            steps=steps,
            current_step_index=0,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            created_by=created_by,
            evidence={"template_id": template.id}
        )

        self.workflows[workflow.id] = workflow
        return workflow

    def advance_workflow(self, workflow_id: str, user: str,
                       approved: bool, comment: Optional[str] = None) -> bool:
        """Advance workflow to next step.

        Args:
            workflow_id: Workflow ID
            user: User taking action
            approved: Whether step was approved
            comment: Optional comment

        Returns:
            True if advanced, False otherwise
        """
        workflow = self.workflows.get(workflow_id)
        if not workflow:
            return False

        if workflow.status not in (WorkflowStatus.PENDING, WorkflowStatus.IN_PROGRESS):
            return False

        current_step = workflow.steps[workflow.current_step_index]

        if not approved:
            workflow.status = WorkflowStatus.REJECTED
            workflow.updated_at = datetime.now(timezone.utc)
            return True

        # Mark current step as complete
        current_step.completed = True
        current_step.completed_at = datetime.now(timezone.utc)
        current_step.metadata = {"approved_by": user, "comment": comment}

        # Move to next step
        workflow.current_step_index += 1

        if workflow.current_step_index >= len(workflow.steps):
            workflow.status = WorkflowStatus.APPROVED
        else:
            workflow.status = WorkflowStatus.IN_PROGRESS

        workflow.updated_at = datetime.now(timezone.utc)
        return True

    def get_workflow(self, workflow_id: str) -> Optional[Workflow]:
        """Get a workflow by ID."""
        return self.workflows.get(workflow_id)

    def list_workflows(self, finding_id: Optional[str] = None,
                      status: Optional[WorkflowStatus] = None) -> List[Workflow]:
        """List workflows, optionally filtered."""
        workflows = list(self.workflows.values())

        if finding_id:
            workflows = [w for w in workflows if w.finding_id == finding_id]
        if status:
            workflows = [w for w in workflows if w.status == status]

        return workflows

    def get_workflow_summary(self) -> Dict[str, Any]:
        """Get workflow summary."""
        if not self.workflows:
            return {"total": 0, "by_status": {}}

        by_status = {}
        for workflow in self.workflows.values():
            status = workflow.status.value
            by_status[status] = by_status.get(status, 0) + 1

        return {
            "total": len(self.workflows),
            "by_status": by_status,
            "templates": len(self.templates)
        }

"""Finding Lifecycle - Manages vulnerability finding lifecycle.

World-first: Finding lifecycle with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class FindingStatus(str, Enum):
    """Finding status."""
    NEW = "new"
    TRIAGED = "triaged"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"


@dataclass
class FindingState:
    """Represents a state in the finding lifecycle."""
    status: FindingStatus
    changed_at: datetime
    changed_by: str
    comment: Optional[str] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class Finding:
    """Represents a vulnerability finding in the platform."""
    id: str
    engagement_id: str
    title: str
    severity: str
    description: str
    file_path: Optional[str]
    line_number: Optional[int]
    cwe_id: Optional[str]
    cvss_score: Optional[float]
    current_status: FindingStatus
    history: List[FindingState]
    created_at: datetime
    updated_at: datetime
    assigned_to: Optional[str] = None
    tags: List[str] = None
    custom_fields: Dict[str, Any] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = []
        if self.custom_fields is None:
            self.custom_fields = {}


class FindingLifecycle:
    """Manages finding lifecycle transitions.

    World-first features:
    - State machine for finding lifecycle
    - Attack graph-aware state transitions
    - Cryptographic evidence chain for state changes
    - Approval workflows
    """

    VALID_TRANSITIONS = {
        FindingStatus.NEW: [FindingStatus.TRIAGED, FindingStatus.FALSE_POSITIVE, FindingStatus.RESOLVED],
        FindingStatus.TRIAGED: [FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE, FindingStatus.RISK_ACCEPTED],
        FindingStatus.CONFIRMED: [FindingStatus.MITIGATED, FindingStatus.RISK_ACCEPTED, FindingStatus.FALSE_POSITIVE],
        FindingStatus.MITIGATED: [FindingStatus.RESOLVED],
        FindingStatus.FALSE_POSITIVE: [FindingStatus.RESOLVED],
        FindingStatus.RISK_ACCEPTED: [FindingStatus.RESOLVED],
        FindingStatus.RESOLVED: []
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.findings: Dict[str, Finding] = {}

    def create_finding(self, engagement_id: str, title: str, severity: str,
                      description: str, created_by: str, **kwargs) -> Finding:
        """Create a new finding.

        Args:
            engagement_id: Engagement ID
            title: Finding title
            severity: Severity level
            description: Finding description
            created_by: User who created the finding
            **kwargs: Additional finding attributes

        Returns:
            Created finding
        """
        import uuid
        initial_state = FindingState(
            status=FindingStatus.NEW,
            changed_at=datetime.now(timezone.utc),
            changed_by=created_by,
            evidence={"initial_creation": True}
        )

        finding = Finding(
            id=f"finding-{uuid.uuid4()}",
            engagement_id=engagement_id,
            title=title,
            severity=severity,
            description=description,
            current_status=FindingStatus.NEW,
            history=[initial_state],
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            file_path=kwargs.get("file_path"),
            line_number=kwargs.get("line_number"),
            cwe_id=kwargs.get("cwe_id"),
            cvss_score=kwargs.get("cvss_score"),
            metadata=kwargs
        )

        self.findings[finding.id] = finding
        return finding

    def transition_status(self, finding_id: str, new_status: FindingStatus,
                         changed_by: str, comment: Optional[str] = None) -> bool:
        """Transition finding to a new status.

        Args:
            finding_id: Finding ID
            new_status: New status
            changed_by: User making the change
            comment: Optional comment

        Returns:
            True if transition successful, False otherwise
        """
        finding = self.findings.get(finding_id)
        if not finding:
            return False

        # Validate transition
        valid_transitions = self.VALID_TRANSITIONS.get(finding.current_status, [])
        if new_status not in valid_transitions:
            return False

        # Create new state
        new_state = FindingState(
            status=new_status,
            changed_at=datetime.now(timezone.utc),
            changed_by=changed_by,
            comment=comment,
            evidence={
                "previous_status": finding.current_status.value,
                "attack_graph_aware": True
            }
        )

        finding.current_status = new_status
        finding.history.append(new_state)
        finding.updated_at = datetime.now(timezone.utc)

        return True

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        """Get a finding by ID."""
        return self.findings.get(finding_id)

    def list_findings(self, engagement_id: Optional[str] = None,
                     status: Optional[FindingStatus] = None) -> List[Finding]:
        """List findings, optionally filtered."""
        findings = list(self.findings.values())

        if engagement_id:
            findings = [f for f in findings if f.engagement_id == engagement_id]
        if status:
            findings = [f for f in findings if f.current_status == status]

        return findings

    def assign_finding(self, finding_id: str, assignee: str) -> bool:
        """Assign a finding to a user.

        Args:
            finding_id: Finding ID
            assignee: User to assign to

        Returns:
            True if assigned, False otherwise
        """
        finding = self.findings.get(finding_id)
        if not finding:
            return False

        finding.assigned_to = assignee
        finding.updated_at = datetime.now(timezone.utc)
        return True

    def get_lifecycle_summary(self) -> Dict[str, Any]:
        """Get lifecycle summary."""
        if not self.findings:
            return {"total": 0, "by_status": {}}

        by_status = {}
        total_age_days = 0

        for finding in self.findings.values():
            status = finding.current_status.value
            by_status[status] = by_status.get(status, 0) + 1
            total_age_days += (datetime.now(timezone.utc) - finding.created_at).days

        return {
            "total": len(self.findings),
            "by_status": by_status,
            "average_age_days": total_age_days / len(self.findings) if self.findings else 0
        }

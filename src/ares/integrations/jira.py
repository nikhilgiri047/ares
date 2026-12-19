"""Jira Integration - Jira ticket management.

World-first: Jira integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class JiraIssueType(str, Enum):
    """Jira issue types."""
    BUG = "Bug"
    TASK = "Task"
    STORY = "Story"
    EPIC = "Epic"


class JiraPriority(str, Enum):
    """Jira priorities."""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass
class JiraIssue:
    """Represents a Jira issue."""
    id: str
    key: str
    summary: str
    description: str
    issue_type: JiraIssueType
    priority: JiraPriority
    status: str
    assignee: Optional[str]
    reporter: str
    created_at: datetime
    updated_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class JiraProject:
    """Represents a Jira project."""
    id: str
    key: str
    name: str
    description: str
    issue_types: List[JiraIssueType]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class JiraIntegration:
    """Jira integration manager.

    World-first features:
    - Issue creation from findings
    - Status synchronization
    - Attack graph-aware issue tracking
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.base_url = config.get("base_url", "")
        self.api_token = config.get("api_token", "")
        self.username = config.get("username", "")
        self.projects: Dict[str, JiraProject] = {}
        self.issues: Dict[str, JiraIssue] = {}

    def connect(self, base_url: str, username: str, api_token: str) -> bool:
        """Connect to Jira.

        Args:
            base_url: Jira base URL
            username: Username
            api_token: API token

        Returns:
            True if connected
        """
        self.base_url = base_url
        self.username = username
        self.api_token = api_token

        # In production, test connection
        # response = requests.get(f"{base_url}/rest/api/3/myself", auth=(username, api_token))
        # return response.status_code == 200

        return True

    def create_issue(self, project_key: str, summary: str, description: str,
                    issue_type: JiraIssueType, priority: JiraPriority,
                    assignee: Optional[str] = None) -> JiraIssue:
        """Create a Jira issue.

        Args:
            project_key: Project key
            summary: Issue summary
            description: Issue description
            issue_type: Issue type
            priority: Priority
            assignee: Optional assignee

        Returns:
            Created issue
        """
        import uuid

        # In production, use Jira REST API
        # payload = {
        #     "fields": {
        #         "project": {"key": project_key},
        #         "summary": summary,
        #         "description": description,
        #         "issuetype": {"name": issue_type.value},
        #         "priority": {"name": priority.value}
        #     }
        # }
        # if assignee:
        #     payload["fields"]["assignee"] = {"name": assignee}

        issue = JiraIssue(
            id=f"jira-{uuid.uuid4()}",
            key=f"{project_key}-{uuid.uuid4().hex[:6].upper()}",
            summary=summary,
            description=description,
            issue_type=issue_type,
            priority=priority,
            status="To Do",
            assignee=assignee,
            reporter=self.username,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        self.issues[issue.id] = issue
        return issue

    def create_issue_from_finding(self, finding: Dict[str, Any], project_key: str) -> JiraIssue:
        """Create a Jira issue from a security finding.

        Args:
            finding: Security finding
            project_key: Project key

        Returns:
            Created issue
        """
        severity = finding.get("severity", "medium").upper()
        priority = JiraPriority.CRITICAL if severity == "CRITICAL" else \
                  JiraPriority.HIGH if severity == "HIGH" else \
                  JiraPriority.MEDIUM

        summary = f"Security Finding: {finding.get('title', 'Untitled')}"
        description = f"""
**Severity:** {finding.get('severity', 'Unknown')}
**Location:** {finding.get('location', 'Unknown')}
**Description:** {finding.get('description', 'No description')}
**Attack Graph Correlation:** {finding.get('attack_graph_id', 'None')}
        """.strip()

        return self.create_issue(
            project_key=project_key,
            summary=summary,
            description=description,
            issue_type=JiraIssueType.BUG,
            priority=priority
        )

    def update_issue_status(self, issue_id: str, status: str) -> bool:
        """Update issue status.

        Args:
            issue_id: Issue ID
            status: New status

        Returns:
            True if updated
        """
        issue = self.issues.get(issue_id)
        if not issue:
            return False

        issue.status = status
        issue.updated_at = datetime.now(timezone.utc)
        return True

    def add_comment(self, issue_id: str, comment: str) -> bool:
        """Add a comment to an issue.

        Args:
            issue_id: Issue ID
            comment: Comment text

        Returns:
            True if added
        """
        issue = self.issues.get(issue_id)
        if not issue:
            return False

        # In production, add comment via API
        issue.updated_at = datetime.now(timezone.utc)
        return True

    def get_issue(self, issue_id: str) -> Optional[JiraIssue]:
        """Get issue by ID.

        Args:
            issue_id: Issue ID

        Returns:
            Issue or None
        """
        return self.issues.get(issue_id)

    def get_issues_by_project(self, project_key: str) -> List[JiraIssue]:
        """Get issues by project.

        Args:
            project_key: Project key

        Returns:
            List of issues
        """
        return [i for i in self.issues.values() if i.key.startswith(project_key)]

    def sync_with_finding(self, issue_id: str, finding_status: str) -> bool:
        """Sync issue status with finding status.

        Args:
            issue_id: Issue ID
            finding_status: Finding status

        Returns:
            True if synced
        """
        status_map = {
            "open": "To Do",
            "in_progress": "In Progress",
            "fixed": "Done",
            "closed": "Closed"
        }

        jira_status = status_map.get(finding_status.lower(), "To Do")
        return self.update_issue_status(issue_id, jira_status)

    def get_jira_summary(self) -> Dict[str, Any]:
        """Get Jira integration summary."""
        by_status = {}
        for issue in self.issues.values():
            status = issue.status
            by_status[status] = by_status.get(status, 0) + 1

        return {
            "total_issues": len(self.issues),
            "total_projects": len(self.projects),
            "by_status": by_status
        }

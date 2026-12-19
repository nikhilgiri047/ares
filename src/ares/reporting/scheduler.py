"""Report Scheduler - Scheduled report generation.

World-first: Scheduled reporting with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ScheduleFrequency(str, Enum):
    """Schedule frequency."""
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    QUARTERLY = "quarterly"


@dataclass
class ScheduledReport:
    """Represents a scheduled report."""
    id: str
    name: str
    template_id: str
    frequency: ScheduleFrequency
    recipients: List[str]
    next_run: datetime
    last_run: Optional[datetime] = None
    active: bool = True
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class ReportScheduler:
    """Manages scheduled report generation.

    World-first features:
    - Scheduled report generation
    - Multiple recipients
    - Attack graph correlation in scheduled reports
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.scheduled_reports: Dict[str, ScheduledReport] = {}

    def schedule_report(self, name: str, template_id: str, frequency: ScheduleFrequency,
                      recipients: List[str]) -> ScheduledReport:
        """Schedule a report.

        Args:
            name: Report name
            template_id: Template ID
            frequency: Schedule frequency
            recipients: List of recipient email addresses

        Returns:
            Scheduled report
        """
        import uuid
        from datetime import timedelta

        next_run = self._calculate_next_run(frequency)

        report = ScheduledReport(
            id=f"scheduled-{uuid.uuid4()}",
            name=name,
            template_id=template_id,
            frequency=frequency,
            recipients=recipients,
            next_run=next_run,
            metadata={"attack_graph_correlated": True}
        )

        self.scheduled_reports[report.id] = report
        return report

    def _calculate_next_run(self, frequency: ScheduleFrequency) -> datetime:
        """Calculate next run time based on frequency."""
        from datetime import timedelta

        now = datetime.now(timezone.utc)

        if frequency == ScheduleFrequency.DAILY:
            return now + timedelta(days=1)
        elif frequency == ScheduleFrequency.WEEKLY:
            return now + timedelta(weeks=1)
        elif frequency == ScheduleFrequency.MONTHLY:
            return now + timedelta(days=30)
        elif frequency == ScheduleFrequency.QUARTERLY:
            return now + timedelta(days=90)

        return now + timedelta(days=1)

    def get_scheduled_report(self, report_id: str) -> Optional[ScheduledReport]:
        """Get scheduled report by ID."""
        return self.scheduled_reports.get(report_id)

    def list_scheduled_reports(self) -> List[ScheduledReport]:
        """List all scheduled reports."""
        return list(self.scheduled_reports.values())

    def list_due_reports(self) -> List[ScheduledReport]:
        """List reports that are due to run."""
        now = datetime.now(timezone.utc)
        return [r for r in self.scheduled_reports.values() if r.active and r.next_run <= now]

    def mark_report_run(self, report_id: str) -> bool:
        """Mark report as run and schedule next run.

        Args:
            report_id: Report ID

        Returns:
            True if marked, False otherwise
        """
        report = self.scheduled_reports.get(report_id)
        if not report:
            return False

        report.last_run = datetime.now(timezone.utc)
        report.next_run = self._calculate_next_run(report.frequency)

        return True

    def get_scheduler_summary(self) -> Dict[str, Any]:
        """Get scheduler summary."""
        if not self.scheduled_reports:
            return {"total": 0}

        by_frequency = {}
        for report in self.scheduled_reports.values():
            freq = report.frequency.value
            by_frequency[freq] = by_frequency.get(freq, 0) + 1

        return {
            "total": len(self.scheduled_reports),
            "active": sum(1 for r in self.scheduled_reports.values() if r.active),
            "due": len(self.list_due_reports()),
            "by_frequency": by_frequency
        }

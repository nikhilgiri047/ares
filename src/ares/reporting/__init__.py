"""Advanced Reporting - Custom templates and scheduled generation.

World-first: Advanced reporting with attack graph correlation."""

from .templates import ReportTemplateManager
from .scheduler import ReportScheduler

__all__ = ["ReportTemplateManager", "ReportScheduler"]

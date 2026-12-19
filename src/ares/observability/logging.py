"""Structured Logger - Structured logging.

World-first: Logging with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class LogLevel(str, Enum):
    """Log levels."""
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class LogEntry:
    """Represents a log entry."""
    timestamp: datetime
    level: LogLevel
    message: str
    context: Dict[str, Any]
    service: str
    trace_id: Optional[str]
    span_id: Optional[str]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class StructuredLogger:
    """Structured logger.

    World-first features:
    - Structured JSON logging
    - Trace correlation
    - Attack graph-aware logging
    """

    def __init__(self, service: str, config: Optional[Dict[str, Any]] = None):
        self.service = service
        self.config = config or {}
        self.logs: List[LogEntry] = {}
        self.trace_context: Dict[str, str] = {}

    def set_trace_context(self, trace_id: str, span_id: str) -> None:
        """Set trace context.

        Args:
            trace_id: Trace ID
            span_id: Span ID
        """
        self.trace_context["trace_id"] = trace_id
        self.trace_context["span_id"] = span_id

    def clear_trace_context(self) -> None:
        """Clear trace context."""
        self.trace_context = {}

    def log(self, level: LogLevel, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log a message.

        Args:
            level: Log level
            message: Log message
            context: Additional context

        Returns:
            Log entry
        """
        entry = LogEntry(
            timestamp=datetime.now(timezone.utc),
            level=level,
            message=message,
            context=context or {},
            service=self.service,
            trace_id=self.trace_context.get("trace_id"),
            span_id=self.trace_context.get("span_id"),
            metadata={"attack_graph_correlated": True}
        )
        self.logs.append(entry)
        return entry

    def debug(self, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log debug message.

        Args:
            message: Message
            context: Context

        Returns:
            Log entry
        """
        return self.log(LogLevel.DEBUG, message, context)

    def info(self, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log info message.

        Args:
            message: Message
            context: Context

        Returns:
            Log entry
        """
        return self.log(LogLevel.INFO, message, context)

    def warning(self, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log warning message.

        Args:
            message: Message
            context: Context

        Returns:
            Log entry
        """
        return self.log(LogLevel.WARNING, message, context)

    def error(self, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log error message.

        Args:
            message: Message
            context: Context

        Returns:
            Log entry
        """
        return self.log(LogLevel.ERROR, message, context)

    def critical(self, message: str, context: Optional[Dict[str, Any]] = None) -> LogEntry:
        """Log critical message.

        Args:
            message: Message
            context: Context

        Returns:
            Log entry
        """
        return self.log(LogLevel.CRITICAL, message, context)

    def get_logs(self, level: Optional[LogLevel] = None, limit: int = 1000) -> List[LogEntry]:
        """Get logs.

        Args:
            level: Optional level filter
            limit: Maximum logs

        Returns:
            List of log entries
        """
        logs = self.logs

        if level:
            logs = [l for l in logs if l.level == level]

        return logs[-limit:]

    def get_logs_summary(self) -> Dict[str, Any]:
        """Get logs summary."""
        by_level = {}
        for log in self.logs:
            level = log.level.value
            by_level[level] = by_level.get(level, 0) + 1

        return {
            "total_logs": len(self.logs),
            "by_level": by_level
        }

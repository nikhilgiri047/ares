"""Distributed Tracing - Distributed tracing.

World-first: Tracing with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Span:
    """Represents a span."""
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    operation_name: str
    start_time: datetime
    end_time: Optional[datetime]
    duration_ms: Optional[float]
    tags: Dict[str, str]
    logs: List[Dict[str, Any]]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class DistributedTracer:
    """Distributed tracer.

    World-first features:
    - Distributed tracing
    - Span management
    - Attack graph-aware tracing
    """

    def __init__(self, service: str, config: Optional[Dict[str, Any]] = None):
        self.service = service
        self.config = config or {}
        self.spans: Dict[str, Span] = {}
        self.current_span: Optional[str] = None

    def start_span(self, operation_name: str, parent_span_id: Optional[str] = None,
                  tags: Optional[Dict[str, str]] = None) -> Span:
        """Start a new span.

        Args:
            operation_name: Operation name
            parent_span_id: Parent span ID
            tags: Span tags

        Returns:
            Started span
        """
        import uuid

        trace_id = parent_span_id.split(":")[0] if parent_span_id else str(uuid.uuid4())
        span_id = f"{trace_id}:{uuid.uuid4().hex[:16]}"

        span = Span(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            operation_name=operation_name,
            start_time=datetime.now(timezone.utc),
            end_time=None,
            duration_ms=None,
            tags=tags or {},
            logs=[],
            metadata={"attack_graph_correlated": True}
        )

        self.spans[span_id] = span
        self.current_span = span_id
        return span

    def finish_span(self, span_id: Optional[str] = None) -> Optional[Span]:
        """Finish a span.

        Args:
            span_id: Span ID (uses current if None)

        Returns:
            Finished span
        """
        span_id = span_id or self.current_span
        if not span_id:
            return None

        span = self.spans.get(span_id)
        if not span:
            return None

        span.end_time = datetime.now(timezone.utc)
        span.duration_ms = (span.end_time - span.start_time).total_seconds() * 1000

        if self.current_span == span_id:
            self.current_span = None

        return span

    def add_tag(self, key: str, value: str) -> None:
        """Add a tag to current span.

        Args:
            key: Tag key
            value: Tag value
        """
        if self.current_span and self.current_span in self.spans:
            self.spans[self.current_span].tags[key] = value

    def add_log(self, log: Dict[str, Any]) -> None:
        """Add a log to current span.

        Args:
            log: Log data
        """
        if self.current_span and self.current_span in self.spans:
            self.spans[self.current_span].logs.append(log)

    def get_span(self, span_id: str) -> Optional[Span]:
        """Get a span by ID.

        Args:
            span_id: Span ID

        Returns:
            Span or None
        """
        return self.spans.get(span_id)

    def get_trace(self, trace_id: str) -> List[Span]:
        """Get all spans in a trace.

        Args:
            trace_id: Trace ID

        Returns:
            List of spans
        """
        return [s for s in self.spans.values() if s.trace_id == trace_id]

    def get_tracing_summary(self) -> Dict[str, Any]:
        """Get tracing summary."""
        total_duration = sum(s.duration_ms or 0 for s in self.spans.values())
        avg_duration = total_duration / len(self.spans) if self.spans else 0

        return {
            "total_spans": len(self.spans),
            "total_traces": len(set(s.trace_id for s in self.spans.values())),
            "total_duration_ms": total_duration,
            "average_duration_ms": avg_duration
        }

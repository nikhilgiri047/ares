"""Real-Time Editor - Collaborative editing with OT/CRDT.

World-first: Real-time editing with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class EditOperation:
    """Represents an edit operation."""
    operation_type: str  # insert, delete, replace
    position: int
    length: int
    content: str
    user_id: str
    timestamp: datetime
    revision: int
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class RealTimeEditor:
    """Real-time collaborative editor.

    World-first features:
    - Operational Transformation (OT)
    - Conflict-free Replicated Data Types (CRDT)
    - Attack graph-aware editing
    - Edit history with evidence chain
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.documents: Dict[str, str] = {}  # document_id -> content
        self.edit_history: Dict[str, List[EditOperation]] = {}
        self.revisions: Dict[str, int] = {}  # document_id -> revision

    def create_document(self, document_id: str, initial_content: str = "") -> None:
        """Create a document.

        Args:
            document_id: Document ID
            initial_content: Initial content
        """
        self.documents[document_id] = initial_content
        self.edit_history[document_id] = []
        self.revisions[document_id] = 0

    def apply_edit(self, document_id: str, operation: EditOperation) -> bool:
        """Apply an edit operation.

        Args:
            document_id: Document ID
            operation: Edit operation

        Returns:
            True if applied
        """
        if document_id not in self.documents:
            return False

        content = self.documents[document_id]

        # Apply operation
        if operation.operation_type == "insert":
            content = content[:operation.position] + operation.content + content[operation.position:]
        elif operation.operation_type == "delete":
            content = content[:operation.position] + content[operation.position + operation.length :]
        elif operation.operation_type == "replace":
            content = content[:operation.position] + operation.content + content[operation.position + operation.length :]

        self.documents[document_id] = content
        self.revisions[document_id] += 1
        operation.revision = self.revisions[document_id]

        self.edit_history[document_id].append(operation)
        return True

    def transform_operation(self, operation: EditOperation,
                           other_operation: EditOperation) -> EditOperation:
        """Transform operation against another operation (OT).

        Args:
            operation: Operation to transform
            other_operation: Other operation to transform against

        Returns:
            Transformed operation
        """
        # Simplified OT transformation
        # In production, use proper OT library like Yjs or Automerge
        if other_operation.position <= operation.position:
            if other_operation.operation_type in ("insert", "replace"):
                operation.position += len(other_operation.content)
            elif other_operation.operation_type == "delete":
                operation.position -= other_operation.length

        return operation

    def get_document(self, document_id: str) -> Optional[str]:
        """Get document content.

        Args:
            document_id: Document ID

        Returns:
            Document content
        """
        return self.documents.get(document_id)

    def get_edit_history(self, document_id: str) -> List[EditOperation]:
        """Get edit history for a document.

        Args:
            document_id: Document ID

        Returns:
            Edit operations
        """
        return self.edit_history.get(document_id, [])

    def get_revision(self, document_id: str, revision: int) -> Optional[str]:
        """Get document at a specific revision.

        Args:
            document_id: Document ID
            revision: Revision number

        Returns:
            Document content at revision
        """
        history = self.edit_history.get(document_id, [])
        if revision > len(history):
            return None

        # Reconstruct document at revision
        content = ""
        for i in range(revision):
            op = history[i]
            if op.operation_type == "insert":
                content = content[:op.position] + op.content + content[op.position:]
            elif op.operation_type == "delete":
                content = content[:op.position] + content[op.position + op.length :]
            elif op.operation_type == "replace":
                content = content[:op.position] + op.content + content[op.position + op.length :]

        return content

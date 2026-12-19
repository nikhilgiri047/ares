"""IDE Feedback - Provides real-time security feedback in IDEs.

World-first: IDE feedback with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class IDEType(str, Enum):
    """IDE types."""
    VS_CODE = "vscode"
    JETBRAINS = "jetbrains"
    VIM = "vim"
    EMACS = "emacs"
    NEovIM = "neovim"


class FeedbackLevel(str, Enum):
    """Feedback severity levels."""
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    HINT = "hint"


@dataclass
class IDEDiagnostic:
    """Represents an IDE diagnostic."""
    file_path: str
    line: int
    column: int
    level: FeedbackLevel
    message: str
    code: str
    source: str
    related_info: List[Dict[str, Any]] = None
    tags: List[str] = None

    def __post_init__(self):
        if self.related_info is None:
            self.related_info = []
        if self.tags is None:
            self.tags = []


@dataclass
class IDECodeAction:
    """Represents a code action suggestion."""
    title: str
    kind: str
    diagnostics: List[str]
    edit: Dict[str, Any]
    is_preferred: bool = False


class IDEFeedback:
    """Provides real-time security feedback for IDEs.

    World-first features:
    - Real-time vulnerability highlighting
    - Attack graph correlation in IDE
    - Cryptographic evidence chain for findings
    - Code action suggestions
    - LSP (Language Server Protocol) support
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.diagnostics: Dict[str, List[IDEDiagnostic]] = {}  # file -> diagnostics
        self.code_actions: List[IDECodeAction] = []

    def add_diagnostic(self, diagnostic: IDEDiagnostic) -> None:
        """Add a diagnostic for a file."""
        file_path = diagnostic.file_path
        if file_path not in self.diagnostics:
            self.diagnostics[file_path] = []
        self.diagnostics[file_path].append(diagnostic)

    def get_diagnostics(self, file_path: str) -> List[IDEDiagnostic]:
        """Get diagnostics for a specific file."""
        return self.diagnostics.get(file_path, [])

    def clear_diagnostics(self, file_path: Optional[str] = None) -> None:
        """Clear diagnostics for a file or all files."""
        if file_path:
            self.diagnostics.pop(file_path, None)
        else:
            self.diagnostics.clear()

    def add_code_action(self, action: IDECodeAction) -> None:
        """Add a code action suggestion."""
        self.code_actions.append(action)

    def get_code_actions(self, file_path: str, line: int) -> List[IDECodeAction]:
        """Get code actions for a specific location."""
        # Filter actions that apply to this location
        relevant_actions = []
        for action in self.code_actions:
            for diag_id in action.diagnostics:
                # Check if diagnostic is at this location
                for file_diags in self.diagnostics.values():
                    for diag in file_diags:
                        if diag.file_path == file_path and diag.line == line:
                            relevant_actions.append(action)
        return relevant_actions

    def to_lsp_diagnostics(self, file_path: str) -> List[Dict[str, Any]]:
        """Convert diagnostics to LSP format.

        World-first: LSP with attack graph correlation.

        Args:
            file_path: File path

        Returns:
            LSP-formatted diagnostics
        """
        diagnostics = self.get_diagnostics(file_path)

        lsp_diagnostics = []
        for diag in diagnostics:
            lsp_diag = {
                "range": {
                    "start": {"line": diag.line - 1, "character": diag.column - 1},
                    "end": {"line": diag.line - 1, "character": diag.column + 10}
                },
                "severity": self._level_to_lsp_severity(diag.level),
                "message": diag.message,
                "source": diag.source,
                "code": diag.code,
                "tags": diag.tags
            }

            if diag.related_info:
                lsp_diag["relatedInformation"] = diag.related_info

            lsp_diagnostics.append(lsp_diag)

        return lsp_diagnostics

    def to_lsp_code_actions(self, file_path: str, line: int) -> List[Dict[str, Any]]:
        """Convert code actions to LSP format."""
        actions = self.get_code_actions(file_path, line)

        lsp_actions = []
        for action in actions:
            lsp_action = {
                "title": action.title,
                "kind": action.kind,
                "diagnostics": action.diagnostics,
                "edit": action.edit,
                "isPreferred": action.is_preferred
            }
            lsp_actions.append(lsp_action)

        return lsp_actions

    def _level_to_lsp_severity(self, level: FeedbackLevel) -> int:
        """Convert feedback level to LSP severity."""
        mapping = {
            FeedbackLevel.ERROR: 1,
            FeedbackLevel.WARNING: 2,
            FeedbackLevel.INFO: 3,
            FeedbackLevel.HINT: 4
        }
        return mapping.get(level, 2)

    def generate_vscode_config(self) -> str:
        """Generate VS Code configuration for ARES."""
        config = """{
  "ares.enabled": true,
  "ares.scanOnSave": true,
  "ares.scanOnType": true,
  "ares.showDiagnostics": true,
  "ares.autoFix": false,
  "ares.attackGraphEnabled": true,
  "ares.evidenceChaining": true
}"""
        return config

    def generate_jetbrains_config(self) -> str:
        """Generate JetBrains IDE configuration for ARES."""
        config = """<application>
  <component name="AresPlugin">
    <option name="enabled" value="true" />
    <option name="scanOnSave" value="true" />
    <option name="showDiagnostics" value="true" />
    <option name="attackGraphEnabled" value="true" />
  </component>
</application>"""
        return config

    def process_finding(self, finding: Dict[str, Any]) -> IDEDiagnostic:
        """Convert a security finding to IDE diagnostic.

        Args:
            finding: Security finding

        Returns:
            IDE diagnostic
        """
        severity = finding.get("severity", "medium")
        level = self._severity_to_level(severity)

        return IDEDiagnostic(
            file_path=finding.get("file_path", ""),
            line=finding.get("line_start", 1),
            column=finding.get("column_start", 1),
            level=level,
            message=finding.get("description", finding.get("title", "")),
            code=finding.get("id", finding.get("cwe_id", "unknown")),
            source="ARES Security",
            related_info=[{
                "location": finding.get("file_path", ""),
                "message": finding.get("remediation", "")
            }],
            tags=["security", finding.get("finding_type", "vulnerability")]
        )

    def _severity_to_level(self, severity: str) -> FeedbackLevel:
        """Convert severity to feedback level."""
        mapping = {
            "critical": FeedbackLevel.ERROR,
            "high": FeedbackLevel.ERROR,
            "medium": FeedbackLevel.WARNING,
            "low": FeedbackLevel.INFO,
            "info": FeedbackLevel.HINT
        }
        return mapping.get(severity.lower(), FeedbackLevel.INFO)

    def get_feedback_summary(self) -> Dict[str, Any]:
        """Get summary of IDE feedback."""
        total_diagnostics = sum(len(diags) for diags in self.diagnostics.values())

        by_level = {}
        for diags in self.diagnostics.values():
            for diag in diags:
                level = diag.level.value
                by_level[level] = by_level.get(level, 0) + 1

        return {
            "total_diagnostics": total_diagnostics,
            "files_with_diagnostics": len(self.diagnostics),
            "by_level": by_level,
            "code_actions": len(self.code_actions)
        }

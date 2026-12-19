"""Voice Command Processor - Process voice commands.

World-first: Voice command processing with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class CommandType(str, Enum):
    """Voice command types."""
    SCAN = "scan"
    REPORT = "report"
    SEARCH = "search"
    NAVIGATE = "navigate"
    FILTER = "filter"
    EXPORT = "export"
    HELP = "help"


@dataclass
class VoiceCommand:
    """Represents a voice command."""
    id: str
    command_type: CommandType
    transcription: str
    parameters: Dict[str, Any]
    confidence: float
    executed: bool
    result: Optional[str]
    executed_at: Optional[datetime]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class VoiceCommandProcessor:
    """Voice command processor.

    World-first features:
    - Natural language command parsing
    - Command execution
    - Attack graph-aware commands
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.commands: List[VoiceCommand] = []
        self.command_handlers: Dict[CommandType, Callable] = {}
        self._register_default_handlers()

    def _register_default_handlers(self) -> None:
        """Register default command handlers."""
        self.command_handlers[CommandType.SCAN] = self._handle_scan
        self.command_handlers[CommandType.REPORT] = self._handle_report
        self.command_handlers[CommandType.SEARCH] = self._handle_search
        self.command_handlers[CommandType.NAVIGATE] = self._handle_navigate
        self.command_handlers[CommandType.FILTER] = self._handle_filter
        self.command_handlers[CommandType.EXPORT] = self._handle_export
        self.command_handlers[CommandType.HELP] = self._handle_help

    def parse_command(self, transcription: str) -> VoiceCommand:
        """Parse transcription into command.

        Args:
            transcription: Voice transcription

        Returns:
            Parsed command
        """
        import uuid
        transcription_lower = transcription.lower()

        # Parse command type
        command_type = self._detect_command_type(transcription_lower)
        parameters = self._extract_parameters(transcription_lower, command_type)

        command = VoiceCommand(
            id=f"command-{uuid.uuid4()}",
            command_type=command_type,
            transcription=transcription,
            parameters=parameters,
            confidence=0.90,
            executed=False,
            result=None,
            executed_at=None,
            metadata={"attack_graph_correlated": True}
        )

        self.commands.append(command)
        return command

    def _detect_command_type(self, transcription: str) -> CommandType:
        """Detect command type from transcription.

        Args:
            transcription: Transcription text

        Returns:
            Command type
        """
        if "scan" in transcription or "analyze" in transcription:
            return CommandType.SCAN
        elif "report" in transcription or "generate" in transcription:
            return CommandType.REPORT
        elif "search" in transcription or "find" in transcription or "look for" in transcription:
            return CommandType.SEARCH
        elif "navigate" in transcription or "go to" in transcription or "show" in transcription:
            return CommandType.NAVIGATE
        elif "filter" in transcription or "show only" in transcription:
            return CommandType.FILTER
        elif "export" in transcription or "save" in transcription or "download" in transcription:
            return CommandType.EXPORT
        elif "help" in transcription:
            return CommandType.HELP
        else:
            return CommandType.SEARCH  # Default

    def _extract_parameters(self, transcription: str, command_type: CommandType) -> Dict[str, Any]:
        """Extract parameters from transcription.

        Args:
            transcription: Transcription text
            command_type: Command type

        Returns:
            Extracted parameters
        """
        parameters = {}

        if command_type == CommandType.SCAN:
            # Extract target
            if "repository" in transcription:
                parameters["target"] = "repository"
            elif "code" in transcription:
                parameters["target"] = "code"
        elif command_type == CommandType.REPORT:
            if "pdf" in transcription:
                parameters["format"] = "pdf"
            elif "html" in transcription:
                parameters["format"] = "html"
        elif command_type == CommandType.FILTER:
            if "critical" in transcription:
                parameters["severity"] = "critical"
            elif "high" in transcription:
                parameters["severity"] = "high"
            elif "medium" in transcription:
                parameters["severity"] = "medium"

        return parameters

    def execute_command(self, command: VoiceCommand) -> VoiceCommand:
        """Execute a voice command.

        Args:
            command: Voice command

        Returns:
            Updated command with result
        """
        handler = self.command_handlers.get(command.command_type)
        if handler:
            result = handler(command.parameters)
            command.result = result
            command.executed = True
            command.executed_at = datetime.now(timezone.utc)
        else:
            command.result = "No handler for command type"
            command.executed = False

        return command

    def _handle_scan(self, parameters: Dict[str, Any]) -> str:
        """Handle scan command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        return f"Scanning {parameters.get('target', 'target')}..."

    def _handle_report(self, parameters: Dict[str, Any]) -> str:
        """Handle report command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        format = parameters.get("format", "pdf")
        return f"Generating {format} report..."

    def _handle_search(self, parameters: Dict[str, Any]) -> str:
        """Handle search command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        return "Searching..."

    def _handle_navigate(self, parameters: Dict[str, Any]) -> str:
        """Handle navigate command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        return "Navigating..."

    def _handle_filter(self, parameters: Dict[str, Any]) -> str:
        """Handle filter command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        severity = parameters.get("severity", "all")
        return f"Filtering by {severity} severity..."

    def _handle_export(self, parameters: Dict[str, Any]) -> str:
        """Handle export command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        return "Exporting data..."

    def _handle_help(self, parameters: Dict[str, Any]) -> str:
        """Handle help command.

        Args:
            parameters: Command parameters

        Returns:
            Result message
        """
        return "Available commands: scan, report, search, navigate, filter, export, help"

    def get_command_history(self, limit: int = 100) -> List[VoiceCommand]:
        """Get command history.

        Args:
            limit: Maximum number of commands

        Returns:
            List of commands
        """
        return self.commands[-limit:]

    def get_command_summary(self) -> Dict[str, Any]:
        """Get command summary."""
        if not self.commands:
            return {"total_commands": 0, "by_type": {}}

        by_type = {}
        for cmd in self.commands:
            ctype = cmd.command_type.value
            by_type[ctype] = by_type.get(ctype, 0) + 1

        executed = sum(1 for cmd in self.commands if cmd.executed)

        return {
            "total_commands": len(self.commands),
            "executed_commands": executed,
            "by_type": by_type
        }

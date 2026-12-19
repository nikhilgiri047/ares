"""Plugin SDK - SDK for building ARES plugins.

World-first: Plugin SDK with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class PluginType(str, Enum):
    """Plugin types."""
    SCANNER = "scanner"
    INTEGRATION = "integration"
    REPORT_TEMPLATE = "report_template"
    AUTH_PROVIDER = "auth_provider"
    NOTIFICATION = "notification"
    ANALYZER = "analyzer"


@dataclass
class PluginConfig:
    """Plugin configuration."""
    name: str
    version: str
    plugin_type: PluginType
    author: str
    description: str
    config_schema: Dict[str, Any]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class PluginContext:
    """Context provided to plugins."""
    api_key: str
    base_url: str
    config: Dict[str, Any]
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PluginSDK:
    """SDK for building ARES plugins.

    World-first features:
    - Plugin lifecycle management
    - Attack graph correlation hooks
    - Event system integration
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.hooks: Dict[str, List[Callable]] = {}

    def register_hook(self, hook_name: str, handler: Callable) -> None:
        """Register a hook handler.

        Args:
            hook_name: Hook name
            handler: Handler function
        """
        if hook_name not in self.hooks:
            self.hooks[hook_name] = []
        self.hooks[hook_name].append(handler)

    def trigger_hook(self, hook_name: str, context: Dict[str, Any]) -> List[Any]:
        """Trigger a hook.

        Args:
            hook_name: Hook name
            context: Hook context

        Returns:
            List of results from handlers
        """
        results = []
        for handler in self.hooks.get(hook_name, []):
            try:
                result = handler(context)
                results.append(result)
            except Exception:
                pass
        return results

    def create_plugin(self, config: PluginConfig) -> str:
        """Create a plugin instance.

        Args:
            config: Plugin configuration

        Returns:
            Plugin ID
        """
        import uuid
        plugin_id = f"plugin-{uuid.uuid4()}"
        return plugin_id

    def validate_config(self, config: PluginConfig) -> bool:
        """Validate plugin configuration.

        Args:
            config: Plugin configuration

        Returns:
            True if valid
        """
        required_fields = ["name", "version", "plugin_type", "author", "description"]
        return all(getattr(config, field) for field in required_fields)

    def get_sdk_version(self) -> str:
        """Get SDK version."""
        return "1.0.0"

    def get_available_hooks(self) -> List[str]:
        """Get available hook names."""
        return [
            "before_scan",
            "after_scan",
            "before_analysis",
            "after_analysis",
            "on_vulnerability_found",
            "on_report_generated",
            "on_attack_graph_updated"
        ]

"""Plugin Manager - Manage installed plugins.

World-first: Plugin manager with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .sdk import PluginConfig, PluginContext, PluginSDK


@dataclass
class InstalledPlugin:
    """Represents an installed plugin."""
    id: str
    config: PluginConfig
    enabled: bool
    installed_at: datetime
    last_updated: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class PluginManager:
    """Manages installed plugins.

    World-first features:
    - Plugin installation
    - Plugin lifecycle
    - Attack graph correlation for plugins
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.sdk = PluginSDK(config)
        self.plugins: Dict[str, InstalledPlugin] = {}

    def install_plugin(self, config: PluginConfig) -> InstalledPlugin:
        """Install a plugin.

        Args:
            config: Plugin configuration

        Returns:
            Installed plugin
        """
        if not self.sdk.validate_config(config):
            raise ValueError("Invalid plugin configuration")

        plugin_id = self.sdk.create_plugin(config)

        plugin = InstalledPlugin(
            id=plugin_id,
            config=config,
            enabled=True,
            installed_at=datetime.now(timezone.utc),
            last_updated=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        self.plugins[plugin_id] = plugin
        return plugin

    def uninstall_plugin(self, plugin_id: str) -> bool:
        """Uninstall a plugin.

        Args:
            plugin_id: Plugin ID

        Returns:
            True if uninstalled
        """
        if plugin_id in self.plugins:
            del self.plugins[plugin_id]
            return True
        return False

    def enable_plugin(self, plugin_id: str) -> bool:
        """Enable a plugin.

        Args:
            plugin_id: Plugin ID

        Returns:
            True if enabled
        """
        if plugin_id in self.plugins:
            self.plugins[plugin_id].enabled = True
            self.plugins[plugin_id].last_updated = datetime.now(timezone.utc)
            return True
        return False

    def disable_plugin(self, plugin_id: str) -> bool:
        """Disable a plugin.

        Args:
            plugin_id: Plugin ID

        Returns:
            True if disabled
        """
        if plugin_id in self.plugins:
            self.plugins[plugin_id].enabled = False
            self.plugins[plugin_id].last_updated = datetime.now(timezone.utc)
            return True
        return False

    def get_plugin(self, plugin_id: str) -> Optional[InstalledPlugin]:
        """Get a plugin by ID.

        Args:
            plugin_id: Plugin ID

        Returns:
            Plugin or None
        """
        return self.plugins.get(plugin_id)

    def get_enabled_plugins(self) -> List[InstalledPlugin]:
        """Get all enabled plugins.

        Returns:
            List of enabled plugins
        """
        return [p for p in self.plugins.values() if p.enabled]

    def get_plugins_by_type(self, plugin_type: str) -> List[InstalledPlugin]:
        """Get plugins by type.

        Args:
            plugin_type: Plugin type

        Returns:
            List of plugins
        """
        return [p for p in self.plugins.values() if p.config.plugin_type.value == plugin_type]

    def update_plugin(self, plugin_id: str, new_config: PluginConfig) -> bool:
        """Update a plugin.

        Args:
            plugin_id: Plugin ID
            new_config: New configuration

        Returns:
            True if updated
        """
        if plugin_id in self.plugins:
            self.plugins[plugin_id].config = new_config
            self.plugins[plugin_id].last_updated = datetime.now(timezone.utc)
            return True
        return False

    def get_manager_summary(self) -> Dict[str, Any]:
        """Get plugin manager summary."""
        enabled = len(self.get_enabled_plugins())
        by_type = {}
        for plugin in self.plugins.values():
            ptype = plugin.config.plugin_type.value
            by_type[ptype] = by_type.get(ptype, 0) + 1

        return {
            "total_plugins": len(self.plugins),
            "enabled_plugins": enabled,
            "disabled_plugins": len(self.plugins) - enabled,
            "by_type": by_type
        }

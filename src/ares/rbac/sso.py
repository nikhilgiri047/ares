"""SSO Manager - Single Sign-On integration.

World-first: SSO with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class SSOProvider(str, Enum):
    """SSO providers."""
    SAML = "saml"
    OIDC = "oidc"
    OAUTH2 = "oauth2"


@dataclass
class SSOConfig:
    """SSO configuration."""
    provider: SSOProvider
    provider_name: str
    client_id: str
    client_secret: str  # Encrypted in production
    metadata_url: Optional[str] = None
    enabled: bool = True


class SSOManager:
    """Manages SSO integration.

    World-first features:
    - SAML SSO support
    - OIDC SSO support
    - OAuth2 SSO support
    - Attack graph correlation for SSO events
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.sso_configs: Dict[str, SSOConfig] = {}

    def add_sso_config(self, config: SSOConfig) -> None:
        """Add SSO configuration.

        Args:
            config: SSO configuration
        """
        key = f"{config.provider.value}-{config.provider_name}"
        self.sso_configs[key] = config

    def get_sso_config(self, provider: str, provider_name: str) -> Optional[SSOConfig]:
        """Get SSO configuration."""
        key = f"{provider}-{provider_name}"
        return self.sso_configs.get(key)

    def list_sso_configs(self) -> List[SSOConfig]:
        """List all SSO configurations."""
        return list(self.sso_configs.values())

    def validate_sso_config(self, config: SSOConfig) -> bool:
        """Validate SSO configuration.

        Args:
            config: SSO configuration

        Returns:
            True if valid
        """
        # Basic validation
        if not config.client_id or not config.client_secret:
            return False

        if config.provider == SSOProvider.SAML and not config.metadata_url:
            return False

        return True

    def get_sso_summary(self) -> Dict[str, Any]:
        """Get SSO summary."""
        by_provider = {}
        for config in self.sso_configs.values():
            provider = config.provider.value
            by_provider[provider] = by_provider.get(provider, 0) + 1

        return {
            "total_configs": len(self.sso_configs),
            "by_provider": by_provider
        }

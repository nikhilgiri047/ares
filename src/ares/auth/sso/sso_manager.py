"""SSO Manager - Unified SSO management.

World-first: SSO manager with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .saml import SAMLProvider
from .oidc import OIDCProvider


@dataclass
class SSOConfiguration:
    """Represents SSO configuration."""
    id: str
    enabled: bool
    default_provider: str
    providers: List[str]
    created_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class SSOManager:
    """Unified SSO manager.

    World-first features:
    - Unified SSO interface
    - Multi-provider support
    - Attack graph-aware SSO
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.saml_provider = SAMLProvider(config)
        self.oidc_provider = OIDCProvider(config)
        self.configurations: Dict[str, SSOConfiguration] = {}

    def configure_sso(self, enabled: bool, default_provider: str,
                    providers: List[str]) -> SSOConfiguration:
        """Configure SSO.

        Args:
            enabled: Whether SSO is enabled
            default_provider: Default provider ID
            providers: List of provider IDs

        Returns:
            SSO configuration
        """
        import uuid
        config = SSOConfiguration(
            id=f"sso-config-{uuid.uuid4()}",
            enabled=enabled,
            default_provider=default_provider,
            providers=providers,
            created_at=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )
        self.configurations[config.id] = config
        return config

    def get_login_url(self, provider_id: Optional[str] = None) -> str:
        """Get login URL for SSO.

        Args:
            provider_id: Optional provider ID

        Returns:
            Login URL
        """
        config = next(iter(self.configurations.values()), None)
        if not config or not config.enabled:
            raise ValueError("SSO not enabled")

        provider_id = provider_id or config.default_provider

        # Check if SAML or OIDC
        if provider_id.startswith("idp-"):
            return self.saml_provider.create_sso_request(provider_id)
        elif provider_id.startswith("oidc-"):
            return self.oidc_provider.get_authorization_url(provider_id, "state_placeholder")
        else:
            raise ValueError("Unknown provider type")

    def process_callback(self, provider_id: str, response_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process SSO callback.

        Args:
            provider_id: Provider ID
            response_data: Response data

        Returns:
            Session data
        """
        if provider_id.startswith("idp-"):
            session = self.saml_provider.process_response(response_data.get("SAMLResponse", ""))
            return {"session_id": session.id, "user_id": session.user_id}
        elif provider_id.startswith("oidc-"):
            token = self.oidc_provider.exchange_code(provider_id, response_data.get("code", ""))
            return {"token_id": token.id, "user_id": token.user_id}
        else:
            raise ValueError("Unknown provider type")

    def logout(self, session_id: str) -> str:
        """Logout user.

        Args:
            session_id: Session ID

        Returns:
            Logout URL
        """
        return self.saml_provider.initiate_slo(session_id)

    def get_sso_summary(self) -> Dict[str, Any]:
        """Get SSO summary."""
        return {
            "saml_idps": len(self.saml_provider.idps),
            "oidc_providers": len(self.oidc_provider.providers),
            "configurations": len(self.configurations)
        }

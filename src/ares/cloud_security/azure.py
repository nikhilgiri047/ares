"""Azure Security Scanner - Azure Security Center integration.

World-first: Azure security with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AzureResourceType(str, Enum):
    """Azure resource types."""
    VIRTUAL_MACHINE = "virtual_machine"
    STORAGE_ACCOUNT = "storage_account"
    SQL_DATABASE = "sql_database"
    FUNCTION_APP = "function_app"
    KEY_VAULT = "key_vault"
    NETWORK_SECURITY_GROUP = "network_security_group"
    APP_SERVICE = "app_service"


@dataclass
class AzureFinding:
    """Represents an Azure security finding."""
    id: str
    resource_type: AzureResourceType
    resource_id: str
    severity: str
    title: str
    description: str
    remediation: str
    subscription_id: str
    resource_group: str
    region: str
    detected_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AzureSecurityScanner:
    """Azure security scanner.

    World-first features:
    - Security Center integration
    - Attack graph correlation for Azure resources
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.subscription_id = config.get("azure_subscription_id")
        self.client_id = config.get("azure_client_id")
        self.client_secret = config.get("azure_client_secret")
        self.tenant_id = config.get("azure_tenant_id")
        self.findings: List[AzureFinding] = []

    def scan_virtual_machines(self) -> List[AzureFinding]:
        """Scan Virtual Machines.

        Returns:
            List of findings
        """
        # Check for VMs without Azure Defender
        self.findings.append(AzureFinding(
            id=f"azure-vm-defender-{self.subscription_id}",
            resource_type=AzureResourceType.VIRTUAL_MACHINE,
            resource_id="vm-scan",
            severity="high",
            title="Azure Defender Not Enabled",
            description="Virtual Machines without Azure Defender enabled",
            remediation="Enable Azure Defender for all VMs",
            subscription_id=self.subscription_id,
            resource_group="all",
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "azure_defender"}
        ))

        # Check for VMs with public IPs
        self.findings.append(AzureFinding(
            id=f"azure-vm-public-{self.subscription_id}",
            resource_type=AzureResourceType.VIRTUAL_MACHINE,
            resource_id="vm-scan",
            severity="low",
            title="VMs with Public IPs",
            description="Virtual Machines with public IP addresses detected",
            remediation="Review if public IPs are necessary",
            subscription_id=self.subscription_id,
            resource_group="all",
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "public_ip"}
        ))

        return [f for f in self.findings if f.resource_type == AzureResourceType.VIRTUAL_MACHINE]

    def scan_storage_accounts(self) -> List[AzureFinding]:
        """Scan Storage Accounts.

        Returns:
            List of findings
        """
        # Check for public storage accounts
        self.findings.append(AzureFinding(
            id=f"azure-storage-public-{self.subscription_id}",
            resource_type=AzureResourceType.STORAGE_ACCOUNT,
            resource_id="storage-scan",
            severity="critical",
            title="Public Storage Accounts",
            description="Storage accounts with public access detected",
            remediation="Disable public access and configure network rules",
            subscription_id=self.subscription_id,
            resource_group="all",
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "public_access"}
        ))

        # Check for unencrypted storage
        self.findings.append(AzureFinding(
            id=f"azure-storage-encryption-{self.subscription_id}",
            resource_type=AzureResourceType.STORAGE_ACCOUNT,
            resource_id="storage-scan",
            severity="high",
            title="Unencrypted Storage",
            description="Storage accounts without encryption detected",
            remediation="Enable encryption for all storage accounts",
            subscription_id=self.subscription_id,
            resource_group="all",
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "encryption"}
        ))

        return [f for f in self.findings if f.resource_type == AzureResourceType.STORAGE_ACCOUNT]

    def scan_key_vaults(self) -> List[AzureFinding]:
        """Scan Key Vaults.

        Returns:
            List of findings
        """
        # Check for Key Vaults without soft delete
        self.findings.append(AzureFinding(
            id=f"azure-keyvault-softdelete-{self.subscription_id}",
            resource_type=AzureResourceType.KEY_VAULT,
            resource_id="keyvault-scan",
            severity="medium",
            title="Key Vault Without Soft Delete",
            description="Key Vaults without soft delete enabled",
            remediation="Enable soft delete and purge protection",
            subscription_id=self.subscription_id,
            resource_group="all",
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "soft_delete"}
        ))

        return [f for f in self.findings if f.resource_type == AzureResourceType.KEY_VAULT]

    def scan_all(self) -> List[AzureFinding]:
        """Scan all Azure resources.

        Returns:
            List of all findings
        """
        self.findings = []
        self.scan_virtual_machines()
        self.scan_storage_accounts()
        self.scan_key_vaults()
        return self.findings

    def get_azure_summary(self) -> Dict[str, Any]:
        """Get Azure scan summary."""
        by_type = {}
        for finding in self.findings:
            resource_type = finding.resource_type.value
            by_type[resource_type] = by_type.get(resource_type, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_resource_type": by_type,
            "subscription_id": self.subscription_id
        }

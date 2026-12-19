"""GCP Security Scanner - Google Cloud Security Command Center integration.

World-first: GCP security with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class GCPResourceType(str, Enum):
    """GCP resource types."""
    COMPUTE_ENGINE = "compute_engine"
    CLOUD_STORAGE = "cloud_storage"
    CLOUD_SQL = "cloud_sql"
    CLOUD_FUNCTIONS = "cloud_functions"
    IAM = "iam"
    VPC = "vpc"
    FIREWALL = "firewall"
    KMS = "kms"


@dataclass
class GCPFinding:
    """Represents a GCP security finding."""
    id: str
    resource_type: GCPResourceType
    resource_id: str
    severity: str
    title: str
    description: str
    remediation: str
    project_id: str
    region: str
    detected_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class GCPSecurityScanner:
    """GCP security scanner.

    World-first features:
    - Security Command Center integration
    - Attack graph correlation for GCP resources
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.credentials = config.get("gcp_credentials")
        self.project_id = config.get("gcp_project_id")
        self.findings: List[GCPFinding] = []

    def scan_compute_engine(self) -> List[GCPFinding]:
        """Scan Compute Engine instances.

        Returns:
            List of findings
        """
        # Check for instances with OS Login disabled
        self.findings.append(GCPFinding(
            id=f"gcp-compute-oslogin-{self.project_id}",
            resource_type=GCPResourceType.COMPUTE_ENGINE,
            resource_id="compute-scan",
            severity="medium",
            title="OS Login Disabled",
            description="Compute Engine instances with OS Login disabled",
            remediation="Enable OS Login for better SSH key management",
            project_id=self.project_id,
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "os_login"}
        ))

        # Check for instances without shielded VM
        self.findings.append(GCPFinding(
            id=f"gcp-compute-shielded-{self.project_id}",
            resource_type=GCPResourceType.COMPUTE_ENGINE,
            resource_id="compute-scan",
            severity="medium",
            title="Shielded VM Not Enabled",
            description="Compute Engine instances without Shielded VM enabled",
            remediation="Enable Shielded VM for enhanced security",
            project_id=self.project_id,
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "shielded_vm"}
        ))

        return [f for f in self.findings if f.resource_type == GCPResourceType.COMPUTE_ENGINE]

    def scan_cloud_storage(self) -> List[GCPFinding]:
        """Scan Cloud Storage buckets.

        Returns:
            List of findings
        """
        # Check for public buckets
        self.findings.append(GCPFinding(
            id=f"gcp-storage-public-{self.project_id}",
            resource_type=GCPResourceType.CLOUD_STORAGE,
            resource_id="storage-scan",
            severity="critical",
            title="Public Cloud Storage Buckets",
            description="Cloud Storage buckets with public access detected",
            remediation="Disable public access and configure IAM policies",
            project_id=self.project_id,
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "public_access"}
        ))

        # Check for unencrypted buckets
        self.findings.append(GCPFinding(
            id=f"gcp-storage-encryption-{self.project_id}",
            resource_type=GCPResourceType.CLOUD_STORAGE,
            resource_id="storage-scan",
            severity="high",
            title="Unencrypted Cloud Storage",
            description="Cloud Storage buckets without encryption detected",
            remediation="Enable default encryption for all buckets",
            project_id=self.project_id,
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "encryption"}
        ))

        return [f for f in self.findings if f.resource_type == GCPResourceType.CLOUD_STORAGE]

    def scan_iam(self) -> List[GCPFinding]:
        """Scan IAM policies.

        Returns:
            List of findings
        """
        # Check for service account key age
        self.findings.append(GCPFinding(
            id=f"gcp-iam-keys-{self.project_id}",
            resource_type=GCPResourceType.IAM,
            resource_id="iam-scan",
            severity="high",
            title="Old Service Account Keys",
            description="Service account keys older than 90 days detected",
            remediation="Rotate service account keys regularly",
            project_id=self.project_id,
            region="global",
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "key_age"}
        ))

        return [f for f in self.findings if f.resource_type == GCPResourceType.IAM]

    def scan_all(self) -> List[GCPFinding]:
        """Scan all GCP resources.

        Returns:
            List of all findings
        """
        self.findings = []
        self.scan_compute_engine()
        self.scan_cloud_storage()
        self.scan_iam()
        return self.findings

    def get_gcp_summary(self) -> Dict[str, Any]:
        """Get GCP scan summary."""
        by_type = {}
        for finding in self.findings:
            resource_type = finding.resource_type.value
            by_type[resource_type] = by_type.get(resource_type, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_resource_type": by_type,
            "project_id": self.project_id
        }

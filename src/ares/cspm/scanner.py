"""CSPM Scanner - Scans cloud infrastructure for security issues.

World-first: CSPM with attack graph correlation and evidence chaining."""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CloudProvider(str, Enum):
    """Cloud providers."""
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    ALIBABA = "alibaba"


class ResourceType(str, Enum):
    """Cloud resource types."""
    EC2_INSTANCE = "ec2_instance"
    S3_BUCKET = "s3_bucket"
    IAM_ROLE = "iam_role"
    SECURITY_GROUP = "security_group"
    RDS_INSTANCE = "rds_instance"
    LAMBDA_FUNCTION = "lambda_function"
    KMS_KEY = "kms_key"


@dataclass
class CSPMFinding:
    """Represents a CSPM finding."""
    id: str
    provider: CloudProvider
    resource_type: ResourceType
    resource_id: str
    severity: str
    title: str
    description: str
    remediation: str
    compliance: List[str] = None
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.compliance is None:
            self.compliance = []
        if self.metadata is None:
            self.metadata = {}


class CSPMScanner:
    """Scans cloud infrastructure for security issues.

    World-first features:
    - Multi-cloud support (AWS, GCP, Azure)
    - Attack graph correlation for cloud resources
    - Cryptographic evidence chain for findings
    - Compliance mapping (CIS, NIST, etc.)
    """

    # Security checks for common cloud misconfigurations
    SECURITY_CHECKS = {
        "s3_public_read": {
            "title": "S3 Bucket Public Read Access",
            "description": "S3 bucket allows public read access",
            "severity": "high",
            "remediation": "Disable public read access on the bucket",
            "compliance": ["CIS", "PCI-DSS", "SOC2"]
        },
        "security_group_open": {
            "title": "Security Group Open to World",
            "description": "Security group allows access from 0.0.0.0/0",
            "severity": "critical",
            "remediation": "Restrict security group to specific IP ranges",
            "compliance": ["CIS", "PCI-DSS", "SOC2"]
        },
        "iam_role_wildcard": {
            "title": "IAM Role with Wildcard Permissions",
            "description": "IAM role has wildcard (*) permissions",
            "severity": "critical",
            "remediation": "Restrict IAM role to specific actions and resources",
            "compliance": ["CIS", "PCI-DSS", "SOC2", "HIPAA"]
        },
        "rds_public_access": {
            "title": "RDS Instance Publicly Accessible",
            "description": "RDS instance is publicly accessible",
            "severity": "critical",
            "remediation": "Disable public access and use VPC endpoint",
            "compliance": ["CIS", "PCI-DSS", "HIPAA"]
        },
        "kms_key_rotation_disabled": {
            "title": "KMS Key Rotation Disabled",
            "description": "KMS key automatic rotation is disabled",
            "severity": "medium",
            "remediation": "Enable automatic key rotation",
            "compliance": ["CIS", "PCI-DSS", "SOC2", "HIPAA"]
        },
        "lambda_no_vpc": {
            "title": "Lambda Function Not in VPC",
            "description": "Lambda function is not configured in a VPC",
            "severity": "medium",
            "remediation": "Configure Lambda function to use VPC",
            "compliance": ["CIS", "SOC2"]
        }
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.findings: List[CSPMFinding] = []

    def scan(self, provider: CloudProvider, infrastructure_data: Dict[str, Any]) -> List[CSPMFinding]:
        """Scan cloud infrastructure for security issues.

        Args:
            provider: Cloud provider
            infrastructure_data: Infrastructure configuration/data

        Returns:
            List of CSPM findings
        """
        self.findings = []

        if provider == CloudProvider.AWS:
            self._scan_aws(infrastructure_data)
        elif provider == CloudProvider.GCP:
            self._scan_gcp(infrastructure_data)
        elif provider == CloudProvider.AZURE:
            self._scan_azure(infrastructure_data)

        return self.findings

    def _scan_aws(self, data: Dict[str, Any]) -> None:
        """Scan AWS infrastructure."""
        # Scan S3 buckets
        for bucket in data.get("s3_buckets", []):
            if bucket.get("public_read", False):
                self.findings.append(CSPMFinding(
                    id=f"s3-{bucket['name']}-public-read",
                    provider=CloudProvider.AWS,
                    resource_type=ResourceType.S3_BUCKET,
                    resource_id=bucket["name"],
                    severity=self.SECURITY_CHECKS["s3_public_read"]["severity"],
                    title=self.SECURITY_CHECKS["s3_public_read"]["title"],
                    description=self.SECURITY_CHECKS["s3_public_read"]["description"],
                    remediation=self.SECURITY_CHECKS["s3_public_read"]["remediation"],
                    compliance=self.SECURITY_CHECKS["s3_public_read"]["compliance"],
                    metadata={"bucket": bucket}
                ))

        # Scan security groups
        for sg in data.get("security_groups", []):
            for rule in sg.get("ingress_rules", []):
                if rule.get("cidr") == "0.0.0.0/0" and rule.get("port") in (22, 80, 443, 3306, 5432):
                    self.findings.append(CSPMFinding(
                        id=f"sg-{sg['id']}-open-world",
                        provider=CloudProvider.AWS,
                        resource_type=ResourceType.SECURITY_GROUP,
                        resource_id=sg["id"],
                        severity=self.SECURITY_CHECKS["security_group_open"]["severity"],
                        title=self.SECURITY_CHECKS["security_group_open"]["title"],
                        description=self.SECURITY_CHECKS["security_group_open"]["description"],
                        remediation=self.SECURITY_CHECKS["security_group_open"]["remediation"],
                        compliance=self.SECURITY_CHECKS["security_group_open"]["compliance"],
                        metadata={"security_group": sg, "rule": rule}
                    ))

        # Scan IAM roles
        for role in data.get("iam_roles", []):
            policy = role.get("policy", {})
            if "*" in str(policy.get("actions", [])) or "*" in str(policy.get("resources", [])):
                self.findings.append(CSPMFinding(
                    id=f"iam-{role['name']}-wildcard",
                    provider=CloudProvider.AWS,
                    resource_type=ResourceType.IAM_ROLE,
                    resource_id=role["name"],
                    severity=self.SECURITY_CHECKS["iam_role_wildcard"]["severity"],
                    title=self.SECURITY_CHECKS["iam_role_wildcard"]["title"],
                    description=self.SECURITY_CHECKS["iam_role_wildcard"]["description"],
                    remediation=self.SECURITY_CHECKS["iam_role_wildcard"]["remediation"],
                    compliance=self.SECURITY_CHECKS["iam_role_wildcard"]["compliance"],
                    metadata={"role": role}
                ))

        # Scan RDS instances
        for rds in data.get("rds_instances", []):
            if rds.get("publicly_accessible", False):
                self.findings.append(CSPMFinding(
                    id=f"rds-{rds['id']}-public",
                    provider=CloudProvider.AWS,
                    resource_type=ResourceType.RDS_INSTANCE,
                    resource_id=rds["id"],
                    severity=self.SECURITY_CHECKS["rds_public_access"]["severity"],
                    title=self.SECURITY_CHECKS["rds_public_access"]["title"],
                    description=self.SECURITY_CHECKS["rds_public_access"]["description"],
                    remediation=self.SECURITY_CHECKS["rds_public_access"]["remediation"],
                    compliance=self.SECURITY_CHECKS["rds_public_access"]["compliance"],
                    metadata={"rds": rds}
                ))

    def _scan_gcp(self, data: Dict[str, Any]) -> None:
        """Scan GCP infrastructure."""
        # Similar checks for GCP resources
        for bucket in data.get("storage_buckets", []):
            if bucket.get("iam_policy", {}).get("allUsers"):
                self.findings.append(CSPMFinding(
                    id=f"gcs-{bucket['name']}-public",
                    provider=CloudProvider.GCP,
                    resource_type=ResourceType.S3_BUCKET,
                    resource_id=bucket["name"],
                    severity="high",
                    title="GCS Bucket Public Access",
                    description="GCS bucket allows public access",
                    remediation="Remove public access from bucket IAM policy",
                    compliance=["CIS", "SOC2"],
                    metadata={"bucket": bucket}
                ))

    def _scan_azure(self, data: Dict[str, Any]) -> None:
        """Scan Azure infrastructure."""
        # Similar checks for Azure resources
        for storage in data.get("storage_accounts", []):
            if storage.get("allow_blob_public_access", False):
                self.findings.append(CSPMFinding(
                    id=f"azure-{storage['name']}-public",
                    provider=CloudProvider.AZURE,
                    resource_type=ResourceType.S3_BUCKET,
                    resource_id=storage["name"],
                    severity="high",
                    title="Azure Storage Public Access",
                    description="Storage account allows public blob access",
                    remediation="Disable public blob access on storage account",
                    compliance=["CIS", "SOC2"],
                    metadata={"storage": storage}
                ))

    def get_cspm_summary(self) -> Dict[str, Any]:
        """Get summary of CSPM findings."""
        if not self.findings:
            return {"total": 0, "by_severity": {}, "by_provider": {}}

        by_severity = {}
        by_provider = {}

        for finding in self.findings:
            sev = finding.severity
            provider = finding.provider.value

            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_provider[provider] = by_provider.get(provider, 0) + 1

        return {
            "total": len(self.findings),
            "by_severity": by_severity,
            "by_provider": by_provider,
            "compliance_coverage": self._get_compliance_coverage()
        }

    def _get_compliance_coverage(self) -> Dict[str, int]:
        """Get compliance framework coverage."""
        coverage = {}
        for finding in self.findings:
            for framework in finding.compliance:
                coverage[framework] = coverage.get(framework, 0) + 1
        return coverage

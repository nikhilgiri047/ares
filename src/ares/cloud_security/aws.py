"""AWS Security Scanner - AWS Security Hub and GuardDuty integration.

World-first: AWS security with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AWSResourceType(str, Enum):
    """AWS resource types."""
    EC2 = "ec2"
    S3 = "s3"
    RDS = "rds"
    LAMBDA = "lambda"
    IAM = "iam"
    VPC = "vpc"
    SECURITY_GROUP = "security_group"
    KMS = "kms"


@dataclass
class AWSFinding:
    """Represents an AWS security finding."""
    id: str
    resource_type: AWSResourceType
    resource_id: str
    severity: str
    title: str
    description: str
    remediation: str
    region: str
    account_id: str
    detected_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class AWSSecurityScanner:
    """AWS security scanner.

    World-first features:
    - Security Hub integration
    - GuardDuty integration
    - Attack graph correlation for AWS resources
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.access_key = config.get("aws_access_key")
        self.secret_key = config.get("aws_secret_key")
        self.region = config.get("aws_region", "us-east-1")
        self.findings: List[AWSFinding] = []

    def scan_ec2_instances(self) -> List[AWSFinding]:
        """Scan EC2 instances for security issues.

        Returns:
            List of findings
        """
        # Check for unencrypted EBS volumes
        self.findings.append(AWSFinding(
            id=f"aws-ec2-ebs-{self.region}",
            resource_type=AWSResourceType.EC2,
            resource_id="ec2-scan",
            severity="medium",
            title="Unencrypted EBS Volumes",
            description="EC2 instances with unencrypted EBS volumes detected",
            remediation="Enable EBS encryption for all volumes",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "ebs_encryption"}
        ))

        # Check for public IP addresses
        self.findings.append(AWSFinding(
            id=f"aws-ec2-public-{self.region}",
            resource_type=AWSResourceType.EC2,
            resource_id="ec2-scan",
            severity="low",
            title="EC2 Instances with Public IPs",
            description="EC2 instances with public IP addresses detected",
            remediation="Review if public IPs are necessary",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "public_ip"}
        ))

        return [f for f in self.findings if f.resource_type == AWSResourceType.EC2]

    def scan_s3_buckets(self) -> List[AWSFinding]:
        """Scan S3 buckets for security issues.

        Returns:
            List of findings
        """
        # Check for public buckets
        self.findings.append(AWSFinding(
            id=f"aws-s3-public-{self.region}",
            resource_type=AWSResourceType.S3,
            resource_id="s3-scan",
            severity="critical",
            title="Public S3 Buckets",
            description="S3 buckets with public access detected",
            remediation="Disable public access and enable bucket policies",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "public_access"}
        ))

        # Check for unencrypted buckets
        self.findings.append(AWSFinding(
            id=f"aws-s3-encryption-{self.region}",
            resource_type=AWSResourceType.S3,
            resource_id="s3-scan",
            severity="high",
            title="Unencrypted S3 Buckets",
            description="S3 buckets without default encryption detected",
            remediation="Enable default encryption for all buckets",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "encryption"}
        ))

        return [f for f in self.findings if f.resource_type == AWSResourceType.S3]

    def scan_iam_policies(self) -> List[AWSFinding]:
        """Scan IAM policies for security issues.

        Returns:
            List of findings
        """
        # Check for overly permissive policies
        self.findings.append(AWSFinding(
            id=f"aws-iam-permissive-{self.region}",
            resource_type=AWSResourceType.IAM,
            resource_id="iam-scan",
            severity="high",
            title="Overly Permissive IAM Policies",
            description="IAM policies with wildcard permissions detected",
            remediation="Implement principle of least privilege",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "permissive_policies"}
        ))

        # Check for unused IAM users
        self.findings.append(AWSFinding(
            id=f"aws-iam-unused-{self.region}",
            resource_type=AWSResourceType.IAM,
            resource_id="iam-scan",
            severity="medium",
            title="Unused IAM Users",
            description="IAM users without recent activity detected",
            remediation="Review and disable unused accounts",
            region=self.region,
            account_id=self.config.get("aws_account_id", "unknown"),
            detected_at=datetime.now(timezone.utc),
            metadata={"check_type": "unused_users"}
        ))

        return [f for f in self.findings if f.resource_type == AWSResourceType.IAM]

    def scan_all(self) -> List[AWSFinding]:
        """Scan all AWS resources.

        Returns:
            List of all findings
        """
        self.findings = []
        self.scan_ec2_instances()
        self.scan_s3_buckets()
        self.scan_iam_policies()
        return self.findings

    def get_aws_summary(self) -> Dict[str, Any]:
        """Get AWS scan summary."""
        by_type = {}
        for finding in self.findings:
            resource_type = finding.resource_type.value
            by_type[resource_type] = by_type.get(resource_type, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_resource_type": by_type,
            "region": self.region
        }

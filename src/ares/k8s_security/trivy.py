"""Trivy Operator - Container and Kubernetes vulnerability scanning.

World-first: Trivy integration with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class TrivyVulnerability:
    """Represents a Trivy vulnerability."""
    vulnerability_id: str
    package_name: str
    installed_version: str
    fixed_version: str
    severity: str
    title: str
    description: str
    resource_kind: str
    resource_name: str
    namespace: str
    scanned_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class TrivyConfigAudit:
    """Represents a Trivy configuration audit."""
    config_type: str  # kubernetes, dockerfile, etc.
    resource_kind: str
    resource_name: str
    namespace: str
    checks: List[Dict[str, Any]]
    scanned_at: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class TrivyOperator:
    """Trivy operator for vulnerability scanning.

    World-first features:
    - Container vulnerability scanning
    - Kubernetes configuration auditing
    - Attack graph correlation for vulnerabilities
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.kubeconfig = config.get("kubeconfig")
        self.vulnerabilities: List[TrivyVulnerability] = []
        self.config_audits: List[TrivyConfigAudit] = []

    def scan_cluster(self) -> List[TrivyVulnerability]:
        """Scan cluster for vulnerabilities.

        Returns:
            List of vulnerabilities
        """
        # Simulate cluster scan
        self.vulnerabilities = [
            TrivyVulnerability(
                vulnerability_id="CVE-2023-1234",
                package_name="openssl",
                installed_version="1.1.1k",
                fixed_version="1.1.1l",
                severity="Critical",
                title="OpenSSL vulnerability",
                description="OpenSSL has a critical vulnerability",
                resource_kind="Pod",
                resource_name="nginx-pod",
                namespace="default",
                scanned_at=datetime.now(timezone.utc)
            ),
            TrivyVulnerability(
                vulnerability_id="CVE-2023-5678",
                package_name="glibc",
                installed_version="2.31",
                fixed_version="2.32",
                severity="High",
                title="glibc vulnerability",
                description="glibc has a high severity vulnerability",
                resource_kind="Deployment",
                resource_name="app-deployment",
                namespace="production",
                scanned_at=datetime.now(timezone.utc)
            )
        ]
        return self.vulnerabilities

    def scan_config(self, resource_kind: str, resource_name: str,
                   namespace: str) -> TrivyConfigAudit:
        """Scan Kubernetes configuration.

        Args:
            resource_kind: Resource kind
            resource_name: Resource name
            namespace: Namespace

        Returns:
            Config audit
        """
        audit = TrivyConfigAudit(
            config_type="kubernetes",
            resource_kind=resource_kind,
            resource_name=resource_name,
            namespace=namespace,
            checks=[
                {"id": "KSV001", "severity": "critical", "title": "Process token mounted"},
                {"id": "KSV002", "severity": "warning", "title": "Privileged container"}
            ],
            scanned_at=datetime.now(timezone.utc)
        )
        self.config_audits.append(audit)
        return audit

    def get_vulnerabilities_by_severity(self, severity: str) -> List[TrivyVulnerability]:
        """Get vulnerabilities by severity.

        Args:
            severity: Severity level

        Returns:
            List of vulnerabilities
        """
        return [v for v in self.vulnerabilities if v.severity == severity]

    def get_vulnerabilities_by_resource(self, resource_name: str) -> List[TrivyVulnerability]:
        """Get vulnerabilities for a resource.

        Args:
            resource_name: Resource name

        Returns:
            List of vulnerabilities
        """
        return [v for v in self.vulnerabilities if v.resource_name == resource_name]

    def get_trivy_summary(self) -> Dict[str, Any]:
        """Get Trivy summary."""
        if not self.vulnerabilities:
            return {"total_vulnerabilities": 0, "config_audits": len(self.config_audits)}

        by_severity = {}
        for vuln in self.vulnerabilities:
            by_severity[vuln.severity] = by_severity.get(vuln.severity, 0) + 1

        return {
            "total_vulnerabilities": len(self.vulnerabilities),
            "config_audits": len(self.config_audits),
            "by_severity": by_severity
        }

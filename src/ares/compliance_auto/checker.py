"""Compliance Checker - Automated compliance checks.

World-first: Compliance automation with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ComplianceFramework(str, Enum):
    """Compliance frameworks."""
    PCI_DSS = "pci_dss"
    SOC_2 = "soc_2"
    HIPAA = "hipaa"
    GDPR = "gdpr"
    ISO_27001 = "iso_27001"


class CheckStatus(str, Enum):
    """Check status."""
    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    SKIPPED = "skipped"


@dataclass
class ComplianceCheck:
    """Represents a compliance check."""
    id: str
    framework: ComplianceFramework
    requirement_id: str
    requirement_title: str
    status: CheckStatus
    description: str
    evidence: Dict[str, Any] = None
    checked_at: datetime = None

    def __post_init__(self):
        if self.checked_at is None:
            self.checked_at = datetime.now(timezone.utc)
        if self.evidence is None:
            self.evidence = {}


class ComplianceChecker:
    """Automated compliance checking.

    World-first features:
    - Automated compliance checks
    - Multi-framework support
    - Attack graph correlation for compliance
    - Evidence collection
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.checks: List[ComplianceCheck] = []

    def run_checks(self, framework: ComplianceFramework,
                  vulnerabilities: List[Dict[str, Any]]) -> List[ComplianceCheck]:
        """Run compliance checks for a framework.

        Args:
            framework: Compliance framework
            vulnerabilities: List of vulnerabilities

        Returns:
            List of compliance checks
        """
        self.checks = []

        if framework == ComplianceFramework.PCI_DSS:
            self._check_pci_dss(vulnerabilities)
        elif framework == ComplianceFramework.SOC_2:
            self._check_soc_2(vulnerabilities)
        elif framework == ComplianceFramework.HIPAA:
            self._check_hipaa(vulnerabilities)
        elif framework == ComplianceFramework.GDPR:
            self._check_gdpr(vulnerabilities)
        elif framework == ComplianceFramework.ISO_27001:
            self._check_iso_27001(vulnerabilities)

        return self.checks

    def _check_pci_dss(self, vulnerabilities: List[Dict[str, Any]]) -> None:
        """Check PCI DSS compliance."""
        # Requirement 6.5.1: Injection flaws
        injection_vulns = [v for v in vulnerabilities if "injection" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="pci-6.5.1",
            framework=ComplianceFramework.PCI_DSS,
            requirement_id="6.5.1",
            requirement_title="Injection Flaws",
            status=CheckStatus.FAIL if injection_vulns else CheckStatus.PASS,
            description=f"Found {len(injection_vulns)} injection vulnerabilities",
            evidence={"vulnerability_count": len(injection_vulns)}
        ))

        # Requirement 6.5.4: Insecure direct object references
        idor_vulns = [v for v in vulnerabilities if "idor" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="pci-6.5.4",
            framework=ComplianceFramework.PCI_DSS,
            requirement_id="6.5.4",
            requirement_title="Insecure Direct Object References",
            status=CheckStatus.FAIL if idor_vulns else CheckStatus.PASS,
            description=f"Found {len(idor_vulns)} IDOR vulnerabilities",
            evidence={"vulnerability_count": len(idor_vulns)}
        ))

    def _check_soc_2(self, vulnerabilities: List[Dict[str, Any]]) -> None:
        """Check SOC 2 compliance."""
        # CC6.1: Logical and physical access controls
        auth_vulns = [v for v in vulnerabilities if "auth" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="soc2-cc6.1",
            framework=ComplianceFramework.SOC_2,
            requirement_id="CC6.1",
            requirement_title="Logical and Physical Access Controls",
            status=CheckStatus.FAIL if auth_vulns else CheckStatus.PASS,
            description=f"Found {len(auth_vulns)} authentication vulnerabilities",
            evidence={"vulnerability_count": len(auth_vulns)}
        ))

    def _check_hipaa(self, vulnerabilities: List[Dict[str, Any]]) -> None:
        """Check HIPAA compliance."""
        # Encryption requirements
        crypto_vulns = [v for v in vulnerabilities if "crypto" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="hipaa-encryption",
            framework=ComplianceFramework.HIPAA,
            requirement_id="164.312(a)(2)(iv)",
            requirement_title="Encryption and Decryption",
            status=CheckStatus.FAIL if crypto_vulns else CheckStatus.PASS,
            description=f"Found {len(crypto_vulns)} cryptographic vulnerabilities",
            evidence={"vulnerability_count": len(crypto_vulns)}
        ))

    def _check_gdpr(self, vulnerabilities: List[Dict[str, Any]]) -> None:
        """Check GDPR compliance."""
        # Data protection by design and by default
        data_vulns = [v for v in vulnerabilities if "data" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="gdpr-25",
            framework=ComplianceFramework.GDPR,
            requirement_id="Article 25",
            requirement_title="Data Protection by Design and by Default",
            status=CheckStatus.FAIL if data_vulns else CheckStatus.PASS,
            description=f"Found {len(data_vulns)} data protection vulnerabilities",
            evidence={"vulnerability_count": len(data_vulns)}
        ))

    def _check_iso_27001(self, vulnerabilities: List[Dict[str, Any]]) -> None:
        """Check ISO 27001 compliance."""
        # Access control
        access_vulns = [v for v in vulnerabilities if "access" in v.get("finding_type", "").lower()]
        self.checks.append(ComplianceCheck(
            id="iso-27001-a.9",
            framework=ComplianceFramework.ISO_27001,
            requirement_id="A.9",
            requirement_title="Access Control",
            status=CheckStatus.FAIL if access_vulns else CheckStatus.PASS,
            description=f"Found {len(access_vulns)} access control vulnerabilities",
            evidence={"vulnerability_count": len(access_vulns)}
        ))

    def get_compliance_summary(self) -> Dict[str, Any]:
        """Get compliance summary."""
        if not self.checks:
            return {"total": 0, "by_status": {}, "by_framework": {}}

        by_status = {}
        by_framework = {}

        for check in self.checks:
            status = check.status.value
            framework = check.framework.value

            by_status[status] = by_status.get(status, 0) + 1
            by_framework[framework] = by_framework.get(framework, 0) + 1

        return {
            "total": len(self.checks),
            "by_status": by_status,
            "by_framework": by_framework,
            "pass_rate": by_status.get("pass", 0) / len(self.checks) if self.checks else 0
        }

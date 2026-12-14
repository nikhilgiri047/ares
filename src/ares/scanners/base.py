"""Base scanner interface and data classes for ARES security scanners."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(Enum):
    """Finding severity levels with Snyk-inspired priority scoring."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def priority_score(self) -> int:
        """Priority score for sorting (Snyk-style: 1-5 scale mapped to severity)."""
        mapping = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return mapping.get(self, 3)


@dataclass
class Finding:
    """Security finding representation - unified across DAST, SAST, SCA, container scanning."""

    # Core identification
    id: str
    title: str
    description: str

    # Classification
    severity: Severity
    finding_type: str  # sql_injection, xss, etc.

    # Location context
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None

    # CWE/severity scoring (OWASP and NIST mapping)
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None

    # Evidence and context
    evidence: Dict[str, Any] = field(default_factory=dict)
    attack_vector: Optional[str] = None  # network, adjacent, local, physical

    # Remediation fields
    remediation_suggested: Optional[str] = None
    remediation_diff: Optional[str] = None  # AI-generated patch

    # Metadata
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    confidence: float = 0.0  # 0.0-1.0 confidence score
    false_positive: bool = False

    # NVD/VulnDB correlation
    cve_ids: List[str] = field(default_factory=list)
    exploit_available: bool = False  # From ExploitDB/GoVulnDB feeds
    kev_listed: bool = False  # CISA KEV catalog

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "finding_type": self.finding_type,
            "severity": self.severity.value,
            "severity_rank": self.severity.priority_score,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwe_name": self._get_cwe_name(),
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "code_snippet": self.code_snippet,
            "attack_vector": self.attack_vector,
            "confidence": self.confidence,
            "false_positive": self.false_positive,
            "cve_ids": self.cve_ids,
            "exploit_available": self.exploit_available,
            "kev_listed": self.kev_listed,
            "evidence": self.evidence,
            "remediation_suggested": self.remediation_suggested,
            "remediation_diff": self.remediation_diff,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
        }

    def _get_cwe_name(self) -> str:
        """Get CWE category name from CWE ID."""
        cwe_names = {
            "CWE-79": "Cross-site Scripting (XSS)",
            "CWE-89": "SQL Injection",
            "CWE-78": "OS Command Injection",
            "CWE-22": "Path Traversal",
            "CWE-352": "Cross-Site Request Forgery (CSRF)",
            "CWE-200": "Exposure of Sensitive Information",
            "CWE-522": "Insufficiently Protected Credentials",
            "CWE-287": "Improper Authentication",
            "CWE-862": "Missing Authorization",
            "CWE-502": "Deserialization of Untrusted Data",
            "CWE-770": "Allocation of Resources Without Limits",
            "CWE-918": "Server-Side Request Forgery (SSRF)",
            "CWE-639": "Authorization Bypass Through User-Controlled Key",
            "CWE-1390": "Weak Authentication",
            "CWE-359": "Exposure of Private Information",
        }
        return cwe_names.get(self.cwe_id, "Unknown") if self.cwe_id else "Unknown"


@dataclass
class ScanResult:
    """Result from a security scan operation."""

    scan_type: str
    target: str
    target_type: str  # "url", "file_path", "docker_image", "iac_config"
    status: str  # pending, running, completed, failed
    progress: int = 0  # 0-100 percent

    # Scan metadata
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    scanner_version: Optional[str] = None
    profile_used: Optional[str] = None

    # Findings
    findings: List[Finding] = field(default_factory=list)

    # Summary counts (Snyk-style: categorized by impact)
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    # New vs existing (for remediation tracking)
    new_findings: int = 0  # Not seen in previous scans
    resolved_findings: int = 0  # Previously open but now fixed

    # Risk scores
    risk_score: float = 0.0  # 0.0-10.0 composite risk score
    security_grade: str = "F"  # A-F grade based on findings

    # Raw scanner output for forensic analysis
    raw_output: Dict[str, Any] = field(default_factory=dict)

    # Configuration used
    scan_config: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        """Calculate counts after initialization."""
        self._calculate_counts()

    def _calculate_counts(self) -> None:
        """Calculate severity counts and risk score from findings."""
        self.total_findings = len(self.findings)
        self.critical_count = sum(1 for f in self.findings if f.severity == Severity.CRITICAL)
        self.high_count = sum(1 for f in self.findings if f.severity == Severity.HIGH)
        self.medium_count = sum(1 for f in self.findings if f.severity == Severity.MEDIUM)
        self.low_count = sum(1 for f in self.findings if f.severity == Severity.LOW)
        self.info_count = sum(1 for f in self.findings if f.severity == Severity.INFO)

        # Calculate risk score (CVSS-based but normalized to 0-10)
        if self.findings:
            total_cvss = sum(f.cvss_score or 0 for f in self.findings)
            avg_cvss = total_cvss / len(self.findings)
            self.risk_score = min(10.0, (avg_cvss / 10.0) * 10 * (1 + self.total_findings / 10))
        else:
            self.risk_score = 0.0

        self._calculate_grade()

    def _calculate_grade(self) -> None:
        """Calculate security grade based on findings."""
        if not self.findings:
            self.security_grade = "A+"
        elif self.critical_count > 0:
            self.security_grade = "F"
        elif self.high_count > 0:
            self.security_grade = "D"
        elif self.medium_count > 0:
            self.security_grade = "C"
        elif self.low_count > 0:
            self.security_grade = "B"
        else:
            self.security_grade = "A"

    def set_progress(self, progress: int, message: Optional[str] = None) -> None:
        """Update scan progress."""
        self.progress = max(0, min(100, progress))

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "scan_type": self.scan_type,
            "target": self.target,
            "target_type": self.target_type,
            "status": self.status,
            "progress": self.progress,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "scanner_version": self.scanner_version,
            "profile_used": self.profile_used,
            "findings_count": self.total_findings,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
            "risk_score": round(self.risk_score, 2),
            "security_grade": self.security_grade,
            "findings": [f.to_dict() for f in self.findings],
            "scan_config": self.scan_config,
        }


class ScanStatus(Enum):
    """Scan execution states."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class BaseScanner:
    """Abstract base class for all security scanners."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize scanner with optional configuration."""
        self.config = config or {}
        self.name = "base"
        self.version = "0.0.0"
        self.supported_languages: List[str] = []

    def scan(
        self,
        target: str,
        target_type: str,
        profile: Optional[str] = None,
        **kwargs: Any,
    ) -> ScanResult:
        """Run a security scan against the target. Must be implemented by subclasses."""
        raise NotImplementedError("Subclasses must implement scan()")

    def estimate_time(self, target_size: int) -> int:
        """Estimate scan duration in seconds based on target size in bytes."""
        raise NotImplementedError

    def get_priority_score(self, finding: Finding) -> int:
        """
        Calculate priority score using Snyk-style methodology.
        Priority = Severity * CVSS * (1 + Exploit Available) * (1 + KEV Listed)
        """
        severity_factor = finding.severity.priority_score
        cvss_factor = (finding.cvss_score or 0) / 10.0 * 5 if finding.cvss_score else 0.5
        exploit_factor = 1.5 if finding.exploit_available else 1.0
        kev_factor = 1.3 if finding.kev_listed else 1.0

        return int(severity_factor * cvss_factor * exploit_factor * kev_factor * 10)

    def filter_findings_by_severity(
        self, findings: List[Finding], min_severity: Severity
    ) -> List[Finding]:
        """Filter findings to only those at or above the minimum severity."""
        priority = {s: i for i, s in enumerate(list(Severity))[::-1]}
        return [f for f in findings if priority[f.severity] >= priority[min_severity]]

    def aggregate_findings(self, *scan_results: ScanResult) -> List[Finding]:
        """
        Aggregate findings from multiple scan results.
        Deduplicates by CWE and location, merges severities.
        """
        seen: Dict[str, Finding] = {}
        for result in scan_results:
            for finding in result.findings:
                key = f"{finding.cwe_id or finding.finding_type}:{finding.file_path or result.target}"
                if key not in seen or seen[key].severity.priority_score < finding.severity.priority_score:
                    seen[key] = finding
        return list(seen.values())
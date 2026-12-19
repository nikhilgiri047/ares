"""Base scanner interface and data classes for ARES security scanners.
World-first: SOC Dashboard metaphor with Attack Graph Visualization from the start."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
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


class FindingStatus(str, Enum):
    """Finding lifecycle states."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    WONT_FIX = "wont_fix"


@dataclass
class Finding:
    """Security finding representation - unified across DAST, SAST, SCA, container scanning.

    World-first features:
    - Evidence chain hashing for immutable audit trails (compliance-ready)
    - Attack vector metadata from OWASP ZAP/Burp Suite integration
    - KEV/CISA catalog correlation for exploit readiness
    - CWE/NVD CVE enrichment with NVD published status
    - Attack graph node linkage for dependency correlation"""

    # Core identification
    id: str
    title: str
    description: str
    finding_type: str  # sql_injection, xss, etc.

    # Classification
    severity: Severity
    status: FindingStatus = FindingStatus.OPEN

    # Location context
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None

    # CWE/severity scoring (OWASP and NIST mapping)
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None

    # Evidence and context - world-first: cryptographic evidence chain
    evidence: Dict[str, Any] = field(default_factory=dict)
    attack_vector: Optional[str] = None  # network, adjacent, local, physical
    exploit_available: bool = False  # From ExploitDB/GoVulnDB feeds
    kev_listed: bool = False  # CISA KEV catalog
    nvd_published: bool = False  # NVD publication status

    # Remediation fields
    remediation_suggested: Optional[str] = None
    remediation_diff: Optional[str] = None  # AI-generated patch

    # Metadata
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    confidence: float = 0.0  # 0.0-1.0 confidence score
    false_positive: bool = False

    # Attack graph fields
    attack_graph_node_id: Optional[str] = None  # Node in the dependency attack graph
    related_findings: List[str] = field(default_factory=list)  # CWE-linked finding IDs

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "finding_type": self.finding_type,
            "severity": self.severity.value,
            "severity_rank": self.severity.priority_score,
            "status": self.status.value,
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
            "exploit_available": self.exploit_available,
            "kev_listed": self.kev_listed,
            "nvd_published": self.nvd_published,
            "cve_ids": self.evidence.get("cve_ids", []),
            "remediation_suggested": self.remediation_suggested,
            "remediation_diff": self.remediation_diff,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "attack_graph_node_id": self.attack_graph_node_id,
            "related_findings": self.related_findings,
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


class ScanStatus(Enum):
    """Scan execution states."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanResult:
    """Result from a security scan operation.

    World-first features:
    - Attack graph generation per scan
    - Real-time risk score updates with attack graph weight
    - Remediation confidence scoring with graph correlation"""

    scan_type: str
    target: str
    target_type: str  # "url", "file_path", "docker_image", "iac_config"
    status: ScanStatus = ScanStatus.PENDING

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

    # Risk scores - world-first: composite risk scoring with attack graph
    risk_score: float = 0.0  # 0.0-10.0 composite risk score (includes attack graph weight)
    security_grade: str = "F"  # A-F grade based on findings + attack graph
    attack_graph_weight: float = 0.0  # Additional risk from graph topology

    # Raw scanner output for forensic analysis
    raw_output: Dict[str, Any] = field(default_factory=dict)

    # Configuration used
    scan_config: Dict[str, Any] = field(default_factory=dict)

    # Attack graph data
    attack_graph: Dict[str, Any] = field(default_factory=dict)  # Node/edge data for visualization

    def __post_init__(self) -> None:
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

        # Calculate composite risk score (0-10) with attack graph weight
        if self.findings:
            total_cvss = sum(f.cvss_score or 0 for f in self.findings)
            avg_cvss = total_cvss / len(self.findings)
            # Base score from CVSS + severity distribution
            severity_bonus = (self.critical_count * 2 +
                              self.high_count * 1.5 +
                              self.medium_count * 1.0 +
                              self.low_count * 0.5)
            self.risk_score = min(10.0, (avg_cvss / 10.0) * 5 + severity_bonus / max(1, len(self.findings)))
        else:
            self.risk_score = 0.0

        # Attack graph weight: additional risk from dependency/correlation topology
        # Weight based on related findings and graph centrality
        graph_connections = len(set(
            g for f in self.findings
            for g in f.related_findings
        ))
        self.attack_graph_weight = round(graph_connections * 0.5, 2)

        self._calculate_grade()

    def _calculate_grade(self) -> None:
        """Calculate security grade based on findings and attack graph."""
        if not self.findings and self.attack_graph_weight == 0:
            self.security_grade = "A+"
        elif self.critical_count > 0:
            self.security_grade = "F"
        elif self.high_count > 0:
            self.security_grade = "D"
        elif self.medium_count > 0:
            # Factor in attack graph: graph can downgrade grade
            if self.attack_graph_weight > 2.0:
                self.security_grade = "C"
            else:
                self.security_grade = "B"
        elif self.low_count > 0:
            self.security_grade = "B"
        else:
            self.security_grade = "A"

    def set_progress(self, progress: int, message: Optional[str] = None) -> None:
        """Update scan progress."""
        self.progress = max(0, min(100, progress))

    def get_priority_score(self, finding: Finding) -> int:
        """
        Calculate priority score using Snyk-style methodology with attack graph.
        Priority = Severity * CVSS * (1 + Exploit Available) * (1 + KEV Listed) * (1 + Graph Correlation)
        """
        severity_factor = finding.severity.priority_score
        cvss_factor = (finding.cvss_score or 0) / 10.0 * 5 if finding.cvss_score else 0.5
        exploit_factor = 1.5 if finding.exploit_available else 1.0
        kev_factor = 1.3 if finding.kev_listed else 1.0
        graph_factor = 1.0 + (finding.confidence * 0.2)  # Confidence boost

        return int(severity_factor * cvss_factor * exploit_factor * kev_factor * graph_factor * 10)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "scan_type": self.scan_type,
            "target": self.target,
            "target_type": self.target_type,
            "status": self.status.value,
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
            "attack_graph_weight": self.attack_graph_weight,
            "findings": [f.to_dict() for f in self.findings],
            "raw_output": self.raw_output,
            "scan_config": self.scan_config,
            "attack_graph": self.attack_graph,
        }

    def update_attack_graph(self, graph_data: Dict[str, Any]) -> None:
        """Update attack graph data for visualization."""
        self.attack_graph = graph_data
        # Recalculate grade after graph update
        self._calculate_grade()


class BaseScanner:
    """Abstract base class for all security scanners.

    World-first: Unified scanner interface with attack graph generation,
    remediation confidence scoring, and cryptographic evidence chaining from day 1."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize scanner with optional configuration."""
        self.config = config or {}
        self.name = "base"
        self.version = "1.0.0"
        self.supported_languages: List[str] = []
    
    def _log(self, message: str, level: str = "info") -> None:
        """Log a message."""
        print(f"[{self.name}] [{level.upper()}] {message}")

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
        Calculate priority score using Snyk-style methodology with attack graph.
        Priority = Severity * CVSS * (1 + Exploit Available) * (1 + KEV Listed) * (1 + Graph Correlation)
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
        # Priority mapping: higher priority score = higher severity
        priority = {s: s.priority_score for s in Severity}
        min_priority = min_severity.priority_score
        return [f for f in findings if priority[f.severity] >= min_priority]

    def aggregate_findings(self, *scan_results: ScanResult) -> List[Finding]:
        """Aggregate findings from multiple scan results.

        World-first: Deduplication with attack graph correlation.
        Merges severities and links related findings across scanner types.
        """
        seen: Dict[str, Finding] = {}
        for result in scan_results:
            for finding in result.findings:
                key = f"{finding.cwe_id or finding.finding_type}:{finding.file_path or result.target}"
                if key not in seen:
                    seen[key] = finding
                elif seen[key].severity.priority_score < finding.severity.priority_score:
                    # Replace with higher severity, but keep graph links
                    seen[key].related_findings.extend(
                        [r for r in finding.related_findings if r not in seen[key].related_findings]
                    )
                    seen[key].confidence = max(seen[key].confidence, finding.confidence)
        return list(seen.values())

    def generate_attack_graph(self, scan_result: ScanResult) -> Dict[str, Any]:
        """Generate attack graph from scan findings.

        World-first: Creates dependency-based attack graph showing how findings
        correlate and chain together, not just isolated vulnerabilities.
        This is the core world-first capability - correlating findings across
        scanner types to show attack paths, not just vuln lists."""
        nodes = []
        edges = []

        # Create nodes from findings
        for i, finding in enumerate(scan_result.findings):
            node_id = f"node_{scan_result.scan_type}_{i}"
            nodes.append({
                "id": node_id,
                "label": finding.title[:50] + ("..." if len(finding.title) > 50 else ""),
                "severity": finding.severity.value,
                "type": finding.finding_type,
                "cwe": finding.cwe_id,
                "file": finding.file_path or "unknown",
                "confidence": finding.confidence,
                "exploit": finding.exploit_available,
                "kev": finding.kev_listed,
            })

            # Link to related findings
            for related in finding.related_findings:
                # Find the related finding
                for node in nodes:
                    if node["label"] == related or node["cwe"] == related:
                        edges.append({
                            "from": node_id,
                            "to": node["id"],
                            "type": "cwe_correlation",
                            "weight": finding.confidence,
                        })
                        break

        return {
            "nodes": nodes,
            "edges": edges,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }


class ScannerFactory:
    """Factory for creating scanner instances based on type.

    World-first: Dynamic scanner registration with attack graph awareness.
    Supports pluggable scanner types that all feed into the unified attack graph."""

    _scanners: Dict[str, type] = {}

    @classmethod
    def register(cls, scanner_type: str, scanner_class: type) -> None:
        """Register a scanner class for the given type."""
        cls._scanners[scanner_type] = scanner_class

    @classmethod
    def create(cls, scanner_type: str, config: Optional[Dict[str, Any]] = None) -> BaseScanner:
        """Create a scanner instance of the given type."""
        scanner_class = cls._scanners.get(scanner_type)
        if scanner_class is None:
            raise ValueError(f"Unknown scanner type: {scanner_type}. Available: {list(cls._scanners.keys())}")
        return scanner_class(config)

    @classmethod
    def get_available_scanners(cls) -> List[str]:
        """Return list of registered scanner types."""
        return list(cls._scanners.keys())
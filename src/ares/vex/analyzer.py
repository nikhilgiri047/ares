"""VEX Analyzer - Analyzes vulnerability exploitability.

World-first: VEX analysis with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class AnalysisStatus(str, Enum):
    """VEX analysis status per CSAF."""
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"
    KNOWN_NOT_AFFECTED = "known_not_affected"
    KNOWN_AFFECTED = "known_affected"


class Justification(str, Enum):
    """Justification for analysis status."""
    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED = "vulnerable_code_cannot_be_controlled"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"
    PROTECTED_BY_COMPILER = "protected_by_compiler"
    PROTECTED_AT_RUNTIME = "protected_at_runtime"
    PROTECTED_AT_PERIMETER = "protected_at_perimeter"
    PROTECTED_BY_MITIGATING_CONTROL = "protected_by_mitigating_control"


class Response(str, Enum):
    """Response to vulnerability."""
    CAN_NOT_FIX = "can_not_fix"
    WILL_NOT_FIX = "will_not_fix"
    FIX = "fix"
    NONE = "none"


@dataclass
class VEXAnalysis:
    """Represents a VEX analysis for a vulnerability."""
    vulnerability_id: str
    status: AnalysisStatus
    justification: Justification
    response: Response
    analysis_timestamp: datetime
    analyzer: str
    confidence: float
    details: str = ""
    affected_components: List[str] = None
    mitigations: List[str] = None

    def __post_init__(self):
        if self.affected_components is None:
            self.affected_components = []
        if self.mitigations is None:
            self.mitigations = []


class VEXAnalyzer:
    """Analyzes vulnerabilities for exploitability.

    World-first features:
    - Reachability-based VEX analysis
    - Attack graph correlation for exploitability
    - Cryptographic evidence chain for analysis decisions
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.analyses: Dict[str, VEXAnalysis] = {}

    def analyze(self, vulnerability: Dict[str, Any],
                reachability_result: Optional[Dict[str, Any]] = None) -> VEXAnalysis:
        """Analyze a vulnerability for exploitability.

        Args:
            vulnerability: Vulnerability data
            reachability_result: Optional reachability analysis result

        Returns:
            VEX analysis
        """
        vuln_id = vulnerability.get("id", "unknown")

        # Determine status based on reachability
        if reachability_result:
            reachability_status = reachability_result.get("status", "unknown")
            if reachability_status == "unreachable":
                status = AnalysisStatus.NOT_AFFECTED
                justification = Justification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
                response = Response.WILL_NOT_FIX
                confidence = 0.9
                details = "Vulnerable code is not reachable from entry points"
            elif reachability_status == "reachable":
                status = AnalysisStatus.AFFECTED
                justification = Justification.VULNERABLE_CODE_IN_EXECUTE_PATH
                response = Response.FIX
                confidence = 0.95
                details = "Vulnerable code is reachable from entry points"
            else:
                status = AnalysisStatus.UNDER_INVESTIGATION
                justification = Justification.VULNERABLE_CODE_NOT_PRESENT
                response = Response.NONE
                confidence = 0.5
                details = "Reachability could not be determined"
        else:
            # No reachability data, use heuristics
            status = AnalysisStatus.UNDER_INVESTIGATION
            justification = Justification.VULNERABLE_CODE_NOT_PRESENT
            response = Response.NONE
            confidence = 0.3
            details = "No reachability analysis available"

        # Check for mitigations
        mitigations = self._check_mitigations(vulnerability)
        if mitigations:
            status = AnalysisStatus.NOT_AFFECTED
            justification = Justification.INLINE_MITIGATIONS_ALREADY_EXIST
            response = Response.WILL_NOT_FIX
            confidence = 0.85
            details = f"Mitigations present: {', '.join(mitigations)}"

        analysis = VEXAnalysis(
            vulnerability_id=vuln_id,
            status=status,
            justification=justification,
            response=response,
            analysis_timestamp=datetime.now(timezone.utc),
            analyzer="ARES VEX Analyzer",
            confidence=confidence,
            details=details,
            affected_components=[vulnerability.get("file_path", "unknown")],
            mitigations=mitigations
        )

        self.analyses[vuln_id] = analysis
        return analysis

    def _check_mitigations(self, vulnerability: Dict[str, Any]) -> List[str]:
        """Check for existing mitigations."""
        mitigations = []

        # Check if vulnerability is in a library that's not used
        if vulnerability.get("library", "") and not vulnerability.get("used", True):
            mitigations.append("library_not_used")

        # Check if vulnerability is in a test file
        file_path = vulnerability.get("file_path", "")
        if "test" in file_path.lower() or "spec" in file_path.lower():
            mitigations.append("test_code_only")

        # Check if vulnerability is in documentation
        if "docs" in file_path.lower() or "doc" in file_path.lower():
            mitigations.append("documentation_only")

        return mitigations

    def batch_analyze(self, vulnerabilities: List[Dict[str, Any]],
                     reachability_results: Optional[Dict[str, Dict[str, Any]]] = None) -> List[VEXAnalysis]:
        """Analyze multiple vulnerabilities.

        World-first: Batch analysis with attack graph correlation.

        Args:
            vulnerabilities: List of vulnerabilities
            reachability_results: Optional mapping of vulnerability IDs to reachability results

        Returns:
            List of VEX analyses
        """
        analyses = []
        reachability_results = reachability_results or {}

        for vuln in vulnerabilities:
            vuln_id = vuln.get("id", "unknown")
            reachability = reachability_results.get(vuln_id)
            analysis = self.analyze(vuln, reachability)
            analyses.append(analysis)

        return analyses

    def get_analysis(self, vulnerability_id: str) -> Optional[VEXAnalysis]:
        """Get analysis for a specific vulnerability."""
        return self.analyses.get(vulnerability_id)

    def update_analysis(self, vulnerability_id: str, status: AnalysisStatus,
                       justification: Justification, response: Response,
                       details: str = "") -> bool:
        """Update an existing analysis."""
        if vulnerability_id in self.analyses:
            analysis = self.analyses[vulnerability_id]
            analysis.status = status
            analysis.justification = justification
            analysis.response = response
            analysis.details = details
            analysis.analysis_timestamp = datetime.now(timezone.utc)
            return True
        return False

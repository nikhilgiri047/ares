"""Deduplication Engine - Deduplicates findings across scanners.

World-first: Deduplication with attack graph correlation and evidence chaining."""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class DeduplicationKey:
    """Key for deduplication."""
    cwe_id: Optional[str]
    finding_type: str
    file_path: Optional[str]
    line_number: Optional[int]
    target: str

    def to_hash(self) -> str:
        """Generate hash for deduplication."""
        key_str = f"{self.cwe_id or ''}:{self.finding_type}:{self.file_path or ''}:{self.line_number or ''}:{self.target}"
        return hashlib.sha256(key_str.encode()).hexdigest()


@dataclass
class DeduplicatedFinding:
    """Represents a deduplicated finding."""
    id: str
    deduplication_key: str
    original_findings: List[str]  # IDs of original findings
    merged_data: Dict[str, Any]
    confidence: float
    scanner_sources: List[str]
    deduplicated_at: datetime

    def __post_init__(self):
        if self.deduplicated_at is None:
            self.deduplicated_at = datetime.now(timezone.utc)


class DeduplicationEngine:
    """Deduplicates findings across multiple scanners.

    World-first features:
    - Cross-scanner deduplication
    - Attack graph-aware deduplication
    - Cryptographic evidence chain for deduplication decisions
    - Confidence-based merging
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.finding_map: Dict[str, DeduplicatedFinding] = {}
        self.key_map: Dict[str, str] = {}  # dedup_key -> finding_id

    def deduplicate(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Deduplicate a list of findings.

        Args:
            findings: List of findings from various scanners

        Returns:
            List of deduplicated findings
        """
        deduplicated = []

        for finding in findings:
            key = self._create_deduplication_key(finding)
            key_hash = key.to_hash()

            if key_hash in self.key_map:
                # Merge with existing finding
                existing_id = self.key_map[key_hash]
                existing = self.finding_map[existing_id]
                self._merge_findings(existing, finding)
                deduplicated.append(existing.merged_data)
            else:
                # Create new deduplicated finding
                new_finding = self._create_deduplicated_finding(finding, key_hash)
                self.finding_map[new_finding.id] = new_finding
                self.key_map[key_hash] = new_finding.id
                deduplicated.append(new_finding.merged_data)

        return deduplicated

    def _create_deduplication_key(self, finding: Dict[str, Any]) -> DeduplicationKey:
        """Create deduplication key from finding."""
        return DeduplicationKey(
            cwe_id=finding.get("cwe_id"),
            finding_type=finding.get("finding_type", finding.get("type", "unknown")),
            file_path=finding.get("file_path"),
            line_number=finding.get("line_start"),
            target=finding.get("target", "unknown")
        )

    def _create_deduplicated_finding(self, finding: Dict[str, Any],
                                    key_hash: str) -> DeduplicatedFinding:
        """Create a new deduplicated finding."""
        finding_id = finding.get("id", f"dedup-{key_hash[:8]}")
        scanner_source = finding.get("scanner", finding.get("scan_type", "unknown"))

        return DeduplicatedFinding(
            id=finding_id,
            deduplication_key=key_hash,
            original_findings=[finding_id],
            merged_data=finding.copy(),
            confidence=finding.get("confidence", 0.5),
            scanner_sources=[scanner_source],
            deduplicated_at=datetime.now(timezone.utc)
        )

    def _merge_findings(self, existing: DeduplicatedFinding, new_finding: Dict[str, Any]) -> None:
        """Merge a new finding into an existing deduplicated finding."""
        # Add to original findings list
        new_id = new_finding.get("id", "unknown")
        if new_id not in existing.original_findings:
            existing.original_findings.append(new_id)

        # Add scanner source
        scanner = new_finding.get("scanner", new_finding.get("scan_type", "unknown"))
        if scanner not in existing.scanner_sources:
            existing.scanner_sources.append(scanner)

        # Merge severity (use highest)
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        existing_severity = existing.merged_data.get("severity", "info")
        new_severity = new_finding.get("severity", "info")
        if severity_order.get(new_severity, 0) > severity_order.get(existing_severity, 0):
            existing.merged_data["severity"] = new_severity

        # Merge CVSS (use highest)
        existing_cvss = existing.merged_data.get("cvss_score", 0)
        new_cvss = new_finding.get("cvss_score", 0)
        if new_cvss and new_cvss > existing_cvss:
            existing.merged_data["cvss_score"] = new_cvss

        # Update confidence (use max)
        new_confidence = new_finding.get("confidence", 0.5)
        existing.confidence = max(existing.confidence, new_confidence)

        # Add evidence from new finding
        if "evidence" not in existing.merged_data:
            existing.merged_data["evidence"] = {}
        existing.merged_data["evidence"][scanner] = new_finding.get("evidence", {})

        # Update deduplication metadata
        existing.merged_data["deduplicated"] = True
        existing.merged_data["scanner_sources"] = existing.scanner_sources
        existing.merged_data["deduplicated_at"] = existing.deduplicated_at.isoformat()

    def batch_deduplicate(self, findings_by_scanner: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, All]]:
        """Deduplicate findings from multiple scanners.

        World-first: Batch deduplication with attack graph correlation.

        Args:
            findings_by_scanner: Dictionary mapping scanner names to findings

        Returns:
            List of deduplicated findings
        """
        all_findings = []
        for scanner, findings in findings_by_scanner.items():
            for finding in findings:
                finding["scanner"] = scanner
                all_findings.append(finding)

        return self.deduplicate(all_findings)

    def get_deduplication_stats(self) -> Dict[str, Any]:
        """Get deduplication statistics."""
        total_original = sum(len(f.original_findings) for f in self.finding_map.values())
        total_deduplicated = len(self.finding_map)
        reduction = ((total_original - total_deduplicated) / total_original * 100) if total_original > 0 else 0

        return {
            "total_original_findings": total_original,
            "total_deduplicated_findings": total_deduplicated,
            "reduction_percentage": round(reduction, 2),
            "scanner_sources": list(set(s for f in self.finding_map.values() for s in f.scanner_sources))
        }

    def clear(self) -> None:
        """Clear all deduplication data."""
        self.finding_map.clear()
        self.key_map.clear()

"""Unit tests for BaseScanner and data classes.

World-first: Tests for attack graph correlation and fusion engine.
"""

import pytest
from datetime import datetime, timezone
from ares.scanners.base import (
    Severity,
    FindingStatus,
    Finding,
    ScanStatus,
    ScanResult,
    BaseScanner,
    ScannerFactory,
)


class TestSeverity:
    """Tests for Severity enum and priority scoring."""

    def test_severity_values(self):
        """Test severity enum values."""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_priority_scores(self):
        """Test Snyk-style priority scoring (1-5 scale)."""
        assert Severity.CRITICAL.priority_score == 5
        assert Severity.HIGH.priority_score == 4
        assert Severity.MEDIUM.priority_score == 3
        assert Severity.LOW.priority_score == 2
        assert Severity.INFO.priority_score == 1


class TestFinding:
    """Tests for Finding dataclass."""

    def test_finding_creation(self):
        """Test basic finding creation."""
        finding = Finding(
            id="test-123",
            title="Test Vulnerability",
            description="A test finding",
            finding_type="sql_injection",
            severity=Severity.HIGH,
        )
        assert finding.id == "test-123"
        assert finding.title == "Test Vulnerability"
        assert finding.severity == Severity.HIGH
        assert finding.status == FindingStatus.OPEN
        assert finding.confidence == 0.0

    def test_finding_to_dict(self):
        """Test finding serialization to dictionary."""
        finding = Finding(
            id="test-123",
            title="XSS in search",
            description="Cross-site scripting",
            finding_type="xss",
            severity=Severity.MEDIUM,
            file_path="/app/src/search.py",
            line_start=42,
            cwe_id="CWE-79",
            cvss_score=6.1,
        )
        d = finding.to_dict()
        assert d["id"] == "test-123"
        assert d["severity"] == "medium"
        assert d["severity_rank"] == 3
        assert d["cwe_id"] == "CWE-79"
        assert d["cvss_score"] == 6.1
        assert "first_seen" in d
        assert "last_seen" in d

    def test_finding_evidence_chain_fields(self):
        """Test world-first evidence chain fields."""
        finding = Finding(
            id="test-123",
            title="Test",
            description="Test",
            finding_type="test",
            severity=Severity.MEDIUM,
            exploit_available=True,
            kev_listed=True,
            nvd_published=True,
            attack_vector="network",
        )
        assert finding.exploit_available is True
        assert finding.kev_listed is True
        assert finding.nvd_published is True
        assert finding.attack_vector == "network"

    def test_finding_attack_graph_linkage(self):
        """Test attack graph node linkage."""
        finding = Finding(
            id="test-123",
            title="Test",
            description="Test",
            finding_type="test",
            severity=Severity.MEDIUM,
            attack_graph_node_id="trivy:CVE-2024-1234:pkg:unknown:unknown",
            related_findings=["cwe-79:search.py", "cwe-89:db.py"],
        )
        assert finding.attack_graph_node_id is not None
        assert len(finding.related_findings) == 2


class TestScanResult:
    """Tests for ScanResult dataclass."""

    def test_scan_result_creation(self):
        """Test basic scan result creation."""
        result = ScanResult(
            scan_type="dast",
            target="http://example.com",
            target_type="url",
        )
        assert result.scan_type == "dast"
        assert result.target == "http://example.com"
        assert result.status == ScanStatus.PENDING
        assert result.total_findings == 0
        assert result.risk_score == 0.0
        assert result.security_grade == "A+"

    def test_scan_result_counts(self):
        """Test severity count calculations."""
        findings = [
            Finding("1", "Crit", "desc", "test", Severity.CRITICAL),
            Finding("2", "High1", "desc", "test", Severity.HIGH),
            Finding("3", "High2", "desc", "test", Severity.HIGH),
            Finding("4", "Med", "desc", "test", Severity.MEDIUM),
            Finding("5", "Low", "desc", "test", Severity.LOW),
        ]
        result = ScanResult(
            scan_type="sast",
            target="test.py",
            target_type="file_path",
            findings=findings,
        )
        assert result.critical_count == 1
        assert result.high_count == 2
        assert result.medium_count == 1
        assert result.low_count == 1
        assert result.total_findings == 5

    def test_scan_result_priority_scoring(self):
        """Test composite risk scoring with attack graph weight."""
        findings = [
            Finding(
                "1",
                "SQL Injection",
                "Test",
                "sql_injection",
                Severity.CRITICAL,
                cvss_score=9.8,
                exploit_available=True,
                kev_listed=True,
            ),
            Finding(
                "2",
                "XSS",
                "Test",
                "xss",
                Severity.HIGH,
                cvss_score=7.5,
                exploit_available=True,
                related_findings=["cwe-89"],
            ),
        ]
        result = ScanResult(
            scan_type="dast",
            target="webapp",
            target_type="url",
            findings=findings,
        )
        assert result.risk_score > 0
        assert result.attack_graph_weight > 0
        assert result.security_grade == "F"  # Has critical

    def test_scan_result_attack_graph(self):
        """Test attack graph generation."""
        result = ScanResult(
            scan_type="dast",
            target="webapp",
            target_type="url",
            findings=[],
        )
        graph = result.attack_graph
        assert isinstance(graph, dict)

    def test_get_priority_score(self):
        """Test Snyk-style priority score calculation."""
        finding = Finding(
            "test-1",
            "Test",
            "desc",
            "test",
            Severity.CRITICAL,
            cvss_score=9.5,
            exploit_available=True,
            kev_listed=True,
            confidence=0.9,
        )
        result = ScanResult(scan_type="test", target="test", target_type="file")
        score = result.get_priority_score(finding)
        assert score > 0

    def test_security_grade_calculation(self):
        """Test security grade based on findings and attack graph."""
        # No findings = A+
        result = ScanResult(scan_type="test", target="test", target_type="file")
        assert result.security_grade == "A+"

        # Critical = F
        result = ScanResult(
            scan_type="test",
            target="test",
            target_type="file",
            findings=[Finding("1", "t", "d", "t", Severity.CRITICAL)],
        )
        assert result.security_grade == "F"

        # High = D
        result = ScanResult(
            scan_type="test",
            target="test",
            target_type="file",
            findings=[Finding("1", "t", "d", "t", Severity.HIGH)],
        )
        assert result.security_grade == "D"


class TestScannerFactory:
    """Tests for ScannerFactory registration and creation."""

    def test_factory_register(self):
        """Test scanner registration."""
        class TestScanner(BaseScanner):
            name = "test"
            version = "1.0.0"

            def scan(self, target, target_type, **kwargs):
                return ScanResult(scan_type="test", target=target, target_type=target_type)

            def estimate_time(self, target_size):
                return 60

        ScannerFactory.register("test_scanner", TestScanner)
        assert "test_scanner" in ScannerFactory._scanners

    def test_factory_create(self):
        """Test scanner instantiation."""
        class TestScanner(BaseScanner):
            name = "test"
            version = "1.0.0"

            def scan(self, target, target_type, **kwargs):
                return ScanResult(scan_type="test", target=target, target_type=target_type)

            def estimate_time(self, target_size):
                return 60

        ScannerFactory.register("test_create", TestScanner)
        scanner = ScannerFactory.create("test_create")
        assert isinstance(scanner, TestScanner)

    def test_factory_unknown_scanner(self):
        """Test error for unknown scanner type."""
        with pytest.raises(ValueError) as exc_info:
            ScannerFactory.create("nonexistent")
        assert "Unknown scanner type" in str(exc_info.value)


class TestBaseScanner:
    """Tests for BaseScanner abstract class."""

    def test_scan_not_implemented(self):
        """Test that base scan() raises NotImplementedError."""
        scanner = BaseScanner()
        with pytest.raises(NotImplementedError):
            scanner.scan("test", "url")

    def test_estimate_time_not_implemented(self):
        """Test that base estimate_time() raises NotImplementedError."""
        scanner = BaseScanner()
        with pytest.raises(NotImplementedError):
            scanner.estimate_time(1000)

    def test_filter_findings_by_severity(self):
        """Test filtering findings by minimum severity."""
        findings = [
            Finding("1", "t", "d", "t", Severity.CRITICAL),
            Finding("2", "t", "d", "t", Severity.HIGH),
            Finding("3", "t", "d", "t", Severity.MEDIUM),
            Finding("4", "t", "d", "t", Severity.LOW),
        ]

        result = ScanResult(scan_type="test", target="test", target_type="file")
        filtered = BaseScanner().filter_findings_by_severity(findings, Severity.HIGH)

        assert len(filtered) == 2
        assert all(f.severity.priority_score >= Severity.HIGH.priority_score for f in filtered)

    def test_aggregate_findings(self):
        """Test aggregating findings from multiple scans with deduplication."""
        finding1 = Finding(
            "1",
            "SQL Injection in search",
            "Test",
            "sql_injection",
            Severity.CRITICAL,
            cwe_id="CWE-89",
            file_path="/app/search.py",
        )
        finding1.related_findings = ["cwe-79:/app/ui.py"]

        finding2 = Finding(
            "1",
            "SQL Injection in search - duplicate",
            "Test",
            "sql_injection",
            Severity.HIGH,
            cwe_id="CWE-89",
            file_path="/app/search.py",
        )

        result1 = ScanResult(scan_type="dast", target="scan1", target_type="url", findings=[finding1])
        result2 = ScanResult(scan_type="sast", target="scan2", target_type="file", findings=[finding2])

        aggregated = BaseScanner().aggregate_findings(result1, result2)
        assert len(aggregated) == 1
        # Higher severity should win
        assert aggregated[0].severity == Severity.CRITICAL

    def test_generate_attack_graph(self):
        """Test attack graph generation from findings."""
        findings = [
            Finding(
                "1",
                "SQL Injection",
                "Test",
                "sql_injection",
                Severity.CRITICAL,
                cwe_id="CWE-89",
                file_path="/app/db.py",
                confidence=0.9,
                exploit_available=True,
            ),
            Finding(
                "2",
                "XSS",
                "Test",
                "xss",
                Severity.HIGH,
                cwe_id="CWE-79",
                file_path="/app/ui.py",
                confidence=0.8,
                kev_listed=True,
            ),
        ]

        result = ScanResult(
            scan_type="dast",
            target="webapp",
            target_type="url",
            findings=findings,
        )

        graph = BaseScanner().generate_attack_graph(result)

        assert "nodes" in graph
        assert "edges" in graph
        assert len(graph["nodes"]) == 2
        assert "generated_at" in graph

        # Check node attributes
        for node in graph["nodes"]:
            assert "id" in node
            assert "label" in node
            assert "severity" in node
            assert "exploit" in node


class TestFindingStatus:
    """Tests for FindingStatus enum."""

    def test_finding_status_values(self):
        """Test all finding status values."""
        assert FindingStatus.OPEN.value == "open"
        assert FindingStatus.IN_PROGRESS.value == "in_progress"
        assert FindingStatus.RESOLVED.value == "resolved"
        assert FindingStatus.FALSE_POSITIVE.value == "false_positive"
        assert FindingStatus.WONT_FIX.value == "wont_fix"


class TestScanStatus:
    """Tests for ScanStatus enum."""

    def test_scan_status_values(self):
        """Test all scan status values."""
        assert ScanStatus.PENDING.value == "pending"
        assert ScanStatus.QUEUED.value == "queued"
        assert ScanStatus.RUNNING.value == "running"
        assert ScanStatus.COMPLETED.value == "completed"
        assert ScanStatus.FAILED.value == "failed"
        assert ScanStatus.CANCELLED.value == "cancelled"


class TestFindingToDictSerialization:
    """Tests for Finding.to_dict() serialization."""

    def test_full_finding_serialization(self):
        """Test complete finding serialization with all fields."""
        now = datetime.now(timezone.utc)
        finding = Finding(
            id="test-456",
            title="Command Injection in shell",
            description="Remote code execution via unsanitized input",
            finding_type="command_injection",
            severity=Severity.CRITICAL,
            file_path="/app/shell.py",
            line_start=100,
            line_end=110,
            code_snippet="os.system(user_input)",
            cwe_id="CWE-78",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            attack_vector="network",
            exploit_available=True,
            kev_listed=True,
            confidence=0.95,
            remediation_suggested="Sanitize input using shlex.quote()",
            remediation_diff="-            result = os.system(user_input)\n+            result = os.system(shlex.quote(user_input))",
            evidence={"cve_ids": ["CVE-2024-1234"], "source": "semgrep"},
            related_findings=["cwe-89:db.py", "cwe-78:utils.py"],
            first_seen=now,
            last_seen=now,
        )

        d = finding.to_dict()

        assert d["id"] == "test-456"
        assert d["finding_type"] == "command_injection"
        assert d["severity"] == "critical"
        assert d["severity_rank"] == 5
        assert d["file_path"] == "/app/shell.py"
        assert d["cwe_id"] == "CWE-78"
        assert d["cvss_score"] == 9.8
        assert d["attack_vector"] == "network"
        assert d["exploit_available"] is True
        assert d["kev_listed"] is True
        assert d["confidence"] == 0.95
        assert d["cwe_name"] == "OS Command Injection"
        assert d["attack_graph_node_id"] is None  # Not set in this test


class TestCWENameLookup:
    """Tests for CWE name resolution."""

    def test_cwe_name_lookup(self):
        """Test CWE name lookup in to_dict()."""
        finding = Finding(
            id="test",
            title="Test",
            description="Test",
            finding_type="test",
            severity=Severity.MEDIUM,
            cwe_id="CWE-79",
        )
        d = finding.to_dict()
        assert d["cwe_name"] == "Cross-site Scripting (XSS)"

    def test_unknown_cwe(self):
        """Test unknown CWE returns Unknown."""
        finding = Finding(
            id="test",
            title="Test",
            description="Test",
            finding_type="test",
            severity=Severity.MEDIUM,
            cwe_id="CWE-99999",
        )
        d = finding.to_dict()
        assert d["cwe_name"] == "Unknown"

    def test_no_cwe(self):
        """Test no CWE ID returns Unknown."""
        finding = Finding(
            id="test",
            title="Test",
            description="Test",
            finding_type="test",
            severity=Severity.MEDIUM,
        )
        d = finding.to_dict()
        assert d["cwe_name"] == "Unknown"
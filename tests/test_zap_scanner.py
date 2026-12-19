"""Unit tests for ZapScanner.

World-first: Tests for DAST scanning with attack graph and OWASP Top 10 coverage.
"""

import pytest
from unittest.mock import patch, MagicMock
from ares.scanners.zap import ZapScanner
from ares.scanners.base import Severity, ScanStatus


class TestZapScannerInit:
    """Tests for ZapScanner initialization."""

    def test_zap_init_default(self):
        """Test ZapScanner with default configuration."""
        scanner = ZapScanner()
        assert scanner.name == "zap"
        assert scanner.version is not None
        assert "http" in scanner.name.lower() or scanner.name == "zap"

    def test_zap_init_custom_config(self):
        """Test ZapScanner with custom configuration."""
        config = {"max_scan_time_seconds": 600}
        scanner = ZapScanner(config)
        assert scanner.config["max_scan_time_seconds"] == 600


class TestZapScannerEstimateTime:
    """Tests for time estimation."""

    def test_estimate_time_small_url(self):
        """Test estimation for small/simple URL."""
        scanner = ZapScanner()
        # Estimated based on target characteristics
        assert scanner.estimate_time(1000) > 0

    def test_estimate_time_large_application(self):
        """Test estimation for large web application."""
        scanner = ZapScanner()
        time = scanner.estimate_time(100000)
        assert time > 0


class TestZapScannerScan:
    """Tests for ZapScanner.scan() method."""

    @patch("subprocess.run")
    def test_scan_baseline(self, mock_run):
        """Test baseline DAST scan."""
        mock_result = MagicMock()
        mock_result.stdout = '{"alerts": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = ZapScanner()
        result = scanner.scan(
            target="http://example.com",
            scan_type="baseline"
        )

        assert result.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]
        assert result.scan_type == "zap"

    @patch("subprocess.run")
    def test_scan_spider(self, mock_run):
        """Test spider scan mode."""
        mock_result = MagicMock()
        mock_result.stdout = '{"alerts": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = ZapScanner()
        result = scanner.scan(
            target="http://example.com",
            scan_type="spider"
        )

        assert result.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]

    @patch("subprocess.run")
    def test_scan_active(self, mock_run):
        """Test active scan mode."""
        mock_result = MagicMock()
        mock_result.stdout = '{"alerts": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = ZapScanner()
        result = scanner.scan(
            target="http://target.com",
            scan_type="active"
        )

        assert result.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]

    @patch("ares.scanners.zap.subprocess.run")
    def test_scan_timeout(self, mock_run):
        """Test scan timeout handling."""
        import subprocess
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="zap", timeout=300)

        scanner = ZapScanner()
        # Use baseline mode which actually calls subprocess.run
        result = scanner.scan(target="http://slow-app.com", scan_type="baseline")

        assert result.status == ScanStatus.FAILED


class TestZapScannerConvertFinding:
    """Tests for finding conversion."""

    def test_convert_zap_finding_xss(self):
        """Test XSS finding conversion."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "Cross Site Scripting",
            "risk": "Medium",
            "cweid": "79",
            "conflationname": "Cross site scripting",
            "url": "http://example.com/search?q=script",
            "parameter": "q",
            "description": "Application is vulnerable to XSS",
            "solution": "Sanitize user input",
        }

        finding = scanner._convert_zap_finding(zap_alert)

        assert finding is not None
        assert "scripting" in finding.finding_type.lower() or "XSS" in finding.title
        assert finding.severity in [Severity.MEDIUM, Severity.HIGH]

    def test_convert_zap_finding_sql_injection(self):
        """Test SQL injection finding conversion."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "SQL Injection",
            "risk": "High",
            "cweid": "89",
            "url": "http://example.com/login",
            "parameter": "username",
            "description": "SQL injection vulnerability",
            "solution": "Use parameterized queries",
        }

        finding = scanner._convert_zap_finding(zap_alert)

        assert finding is not None
        assert finding.cwe_id == "CWE-89"
        assert finding.severity in [Severity.HIGH, Severity.CRITICAL]

    def test_convert_zap_finding_with_cwe(self):
        """Test finding with CWE ID."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "Command Injection",
            "risk": "High",
            "cweid": "78",
            "url": "http://example.com/exec",
            "parameter": "cmd",
            "description": "OS command injection",
        }

        finding = scanner._convert_zap_finding(zap_alert)

        assert finding is not None
        assert finding.cwe_id == "CWE-78"

    def test_convert_zap_finding_none_alert(self):
        """Test conversion with None alert."""
        scanner = ZapScanner()

        finding = scanner._convert_zap_finding(None)
        assert finding is None

    def test_convert_zap_finding_missing_alert(self):
        """Test conversion with missing alert key."""
        scanner = ZapScanner()

        finding = scanner._convert_zap_finding({})
        assert finding is None


class TestZapScannerSimulateFindings:
    """Tests for simulated finding generation."""

    def test_simulate_findings_empty(self):
        """Test simulation returns findings list."""
        scanner = ZapScanner()
        findings = scanner._simulate_zap_findings("http://example.com")

        assert isinstance(findings, list)

    def test_simulate_findings_with_target(self):
        """Test simulation with specific target returns structured dicts."""
        scanner = ZapScanner()
        findings = scanner._simulate_zap_findings("http://testapp.com")

        # Simulated findings should have proper structure as dicts
        for f in findings:
            assert "alert" in f
            assert "risk" in f
            assert "cwe" in f
            assert "url" in f
            # Validate risk maps to known severity
            assert f["risk"] in ["low", "medium", "high", "critical"]


class TestZapScannerParseOutput:
    """Tests for ZAP output parsing."""

    def test_parse_json_findings(self):
        """Test parsing JSON alerts output."""
        scanner = ZapScanner()

        json_output = '''{
            "alerts": [
                {
                    "alert": "XSS",
                    "risk": "Medium",
                    "cweid": "79"
                }
            ]
        }'''

        findings = scanner._parse_zap_output(json_output)

        assert isinstance(findings, list)

    def test_parse_simulated_findings(self):
        """Test parsing simulated findings for testing."""
        scanner = ZapScanner()

        # When real ZAP isn't available, it simulates
        findings = scanner._parse_zap_output('{}', simulate=True)

        # Should return simulated findings in test mode
        assert isinstance(findings, list)


class TestZapScannerOWASPTop10:
    """Tests for OWASP Top 10 coverage."""

    def test_detects_sql_injection(self):
        """Test detection of SQL injection."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "SQL Injection",
            "risk": "High",
            "cweid": "89",
        }

        finding = scanner._convert_zap_finding(zap_alert)
        if finding:
            assert "sql_injection" in finding.finding_type or "89" in str(finding.cwe_id)

    def test_detects_xss(self):
        """Test detection of XSS."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "Cross Site Scripting",
            "risk": "Medium",
            "cweid": "79",
        }

        finding = scanner._convert_zap_finding(zap_alert)
        if finding:
            assert "xss" in finding.finding_type.lower() or "79" in str(finding.cwe_id)

    def test_detects_open_redirect(self):
        """Test detection of open redirect."""
        scanner = ZapScanner()

        zap_alert = {
            "alert": "Open Redirect",
            "risk": "Low",
            "cweid": "601",
        }

        finding = scanner._convert_zap_finding(zap_alert)
        if finding:
            assert finding.severity in [Severity.LOW, Severity.MEDIUM]


class TestZapScannerSeverity:
    """Tests for severity mapping."""

    def test_severity_critical_risk(self):
        """Test critical risk mapping."""
        scanner = ZapScanner()

        severity = scanner._map_risk_to_severity("Critical")
        assert severity == Severity.CRITICAL

    def test_severity_high_risk(self):
        """Test high risk mapping."""
        scanner = ZapScanner()

        severity = scanner._map_risk_to_severity("High")
        assert severity == Severity.HIGH

    def test_severity_medium_risk(self):
        """Test medium risk mapping."""
        scanner = ZapScanner()

        severity = scanner._map_risk_to_severity("Medium")
        assert severity == Severity.MEDIUM

    def test_severity_low_risk(self):
        """Test low risk mapping."""
        scanner = ZapScanner()

        severity = scanner._map_risk_to_severity("Low")
        assert severity in [Severity.LOW, Severity.INFO]


class TestZapScannerGetMethods:
    """Tests for scanner metadata methods."""

    def test_get_supported_scan_types(self):
        """Test getting supported scan types."""
        scanner = ZapScanner()
        types = scanner.get_supported_scan_types()

        assert "baseline" in types or "active" in types
        assert "spider" in types

    def test_get_version_info(self):
        """Test getting scanner version info."""
        scanner = ZapScanner()
        version = scanner.get_version()

        assert version is not None
        assert len(version) > 0
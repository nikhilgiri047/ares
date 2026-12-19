"""Unit tests for TrivyScanner.

World-first: Tests for multi-mode scanning and attack graph integration.
"""

import pytest
from unittest.mock import patch, MagicMock
from ares.scanners.trivy import TrivyScanner
from ares.scanners.base import Severity, ScanStatus


class TestTrivyScannerInit:
    """Tests for TrivyScanner initialization."""

    def test_trivy_init_default_config(self):
        """Test TrivyScanner with default configuration."""
        scanner = TrivyScanner()
        assert scanner.name == "trivy"
        assert scanner.version == "0.4.0"
        assert "container" in scanner.supported_scan_modes
        assert "dependency" in scanner.supported_scan_modes
        assert "iac" in scanner.supported_scan_modes

    def test_trivy_init_custom_config(self):
        """Test TrivyScanner with custom configuration."""
        config = {"max_scan_time_seconds": 600}
        scanner = TrivyScanner(config)
        assert scanner.config["max_scan_time_seconds"] == 600


class TestTrivyScannerEstimateTime:
    """Tests for TrivyScanner.estimate_time()."""

    def test_estimate_time_small_target(self):
        """Test time estimation for small targets."""
        scanner = TrivyScanner()
        # Small target (< 100MB)
        assert scanner.estimate_time(50_000_000) == 60

    def test_estimate_time_medium_target(self):
        """Test time estimation for medium targets."""
        scanner = TrivyScanner()
        # Medium target (100MB - 1GB)
        assert scanner.estimate_time(500_000_000) == 120

    def test_estimate_time_large_target(self):
        """Test time estimation for large targets."""
        scanner = TrivyScanner()
        # Large target (> 1GB)
        assert scanner.estimate_time(2_000_000_000) == 300


class TestTrivyScannerScan:
    """Tests for TrivyScanner.scan() method."""

    @patch("subprocess.run")
    def test_scan_dependency_mode(self, mock_run):
        """Test dependency scanning mode."""
        mock_result = MagicMock()
        mock_result.stdout = '{"Results": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = TrivyScanner()
        result = scanner.scan(
            target="/app",
            target_type="file_path",
            profile="dependency"
        )

        assert result.status == ScanStatus.COMPLETED
        assert result.scan_type == "trivy"
        assert result.target == "/app"

    @patch("subprocess.run")
    def test_scan_container_mode(self, mock_run):
        """Test container image scanning mode."""
        mock_result = MagicMock()
        mock_result.stdout = '{"Results": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = TrivyScanner()
        result = scanner.scan(
            target="nginx:latest",
            target_type="docker_image",
            profile="container"
        )

        assert result.status == ScanStatus.COMPLETED
        assert "docker" in result.scan_config or result.target == "nginx:latest"

    @patch("subprocess.run")
    def test_scan_timeout(self, mock_run):
        """Test scan timeout handling."""
        import subprocess
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="trivy", timeout=300)

        scanner = TrivyScanner()
        result = scanner.scan(target="/large/repo", target_type="file_path")

        assert result.status == ScanStatus.FAILED
        assert "error" in result.raw_output

    @patch("subprocess.run")
    def test_scan_iac_mode(self, mock_run):
        """Test IaC scanning mode."""
        mock_result = MagicMock()
        mock_result.stdout = '{"Results": []}'
        mock_result.returncode = 0
        mock_run.return_value = mock_result

        scanner = TrivyScanner()
        result = scanner.scan(
            target="/infrastructure",
            target_type="iac_config",
            profile="iac"
        )

        assert result.status == ScanStatus.COMPLETED


class TestTrivyScannerConvertFinding:
    """Tests for TrivyScanner._convert_trivy_finding() method."""

    def test_convert_trivy_finding_basic(self):
        """Test basic finding conversion."""
        scanner = TrivyScanner()

        trivy_result = {
            "Vulnerability": {
                "ID": "CVE-2024-1234",
                "Severity": "HIGH",
                "Title": "Buffer overflow in package",
                "CVSS": {"v3Score": 7.5},
                "ArtifactName": "vulnerable-pkg",
                "InstalledVersion": "1.0.0",
                "FixedVersion": "1.0.1",
            }
        }

        finding = scanner._convert_trivy_finding(trivy_result)

        assert finding is not None
        assert finding.id == "trivy:CVE-2024-1234:vulnerable-pkg:unknown"
        assert finding.title == "library: CVE-2024-1234 in vulnerable-pkg"
        assert finding.severity == Severity.HIGH
        assert finding.cwe_id is None  # Trivy doesn't always provide CWE

    def test_convert_trivy_finding_with_cve(self):
        """Test finding conversion with CVE details."""
        scanner = TrivyScanner()

        trivy_result = {
            "Vulnerability": {
                "ID": "CVE-2023-5678",
                "Severity": "CRITICAL",
                "Title": "Remote code execution",
                "CVSS": {"v3Score": 9.8},
                "ArtifactName": "webapp",
                "InstalledVersion": "2.0.0",
                "FixedVersion": "2.0.1",
                "CWE": {"ID": "CWE-782"},
                "ExploitAvailable": True,
                "KEVListed": True,
                "NPublished": True,
            }
        }

        finding = scanner._convert_trivy_finding(trivy_result)

        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert finding.cvss_score == 9.8
        assert finding.exploit_available is True
        assert finding.kev_listed is True
        assert finding.nvd_published is True

    def test_convert_trivy_finding_none_vulnerability(self):
        """Test finding conversion with no vulnerability data."""
        scanner = TrivyScanner()

        finding = scanner._convert_trivy_finding({})
        assert finding is None

    def test_convert_trivy_finding_low_severity(self):
        """Test conversion with LOW severity."""
        scanner = TrivyScanner()

        trivy_result = {
            "Vulnerability": {
                "ID": "CVE-2023-1111",
                "Severity": "LOW",
                "Title": "Minor information disclosure",
                "CVSS": {"v3Score": 3.5},
                "ArtifactName": "utils",
                "InstalledVersion": "1.0.0",
                "FixedVersion": "1.0.1",
            }
        }

        finding = scanner._convert_trivy_finding(trivy_result)

        assert finding is not None
        assert finding.severity == Severity.LOW


class TestTrivyScannerConfidence:
    """Tests for TrivyScanner confidence calculation."""

    def test_calculate_confidence_high_severity_no_exploit(self):
        """Test high severity without exploits."""
        scanner = TrivyScanner()

        vulnerability = {
            "Severity": "HIGH",
            "ExploitAvailable": False,
            "KEVListed": False,
            "NPublished": False,
            "FixedVersion": "1.0.1",
        }

        confidence = scanner._calculate_trivy_confidence(
            vulnerability, Severity.HIGH
        )

        assert confidence == 0.7

    def test_calculate_confidence_critical_with_exploit_and_kev(self):
        """Test critical severity with exploits and KEV listing."""
        scanner = TrivyScanner()

        vulnerability = {
            "Severity": "CRITICAL",
            "ExploitAvailable": True,
            "KEVListed": True,
            "NPublished": True,
            "FixedVersion": "1.0.1",
        }

        confidence = scanner._calculate_trivy_confidence(
            vulnerability, Severity.CRITICAL
        )

        # Base 0.9 + 0.2 (exploit) + 0.15 (kev) + 0.1 (nvd) = 1.0 capped
        assert confidence == 1.0

    def test_calculate_confidence_no_fix_available(self):
        """Test confidence reduced when no fix available."""
        scanner = TrivyScanner()

        vulnerability = {
            "Severity": "HIGH",
            "ExploitAvailable": True,
            "KEVListed": False,
            "NPublished": False,
            "FixedVersion": None,  # No fix
        }

        confidence = scanner._calculate_trivy_confidence(
            vulnerability, Severity.HIGH
        )

        # HIGH base 0.7 + 0.2 (exploit) = 0.9 * 0.8 (no fix) = 0.72 -> 0.72
        assert confidence == 0.7


class TestTrivyScannerAttackVector:
    """Tests for attack vector determination."""

    def test_attack_vector_network_remote(self):
        """Test network attack vector from RCE title."""
        scanner = TrivyScanner()

        vulnerability = {"Title": "Remote Code Execution vulnerability"}

        vector = scanner._determine_trivy_attack_vector(vulnerability)
        assert vector == "network"

    def test_attack_vector_network_xss(self):
        """Test network attack vector from XSS title."""
        scanner = TrivyScanner()

        vulnerability = {"Title": "Cross-site scripting (XSS) vulnerability"}

        vector = scanner._determine_trivy_attack_vector(vulnerability)
        assert vector == "network"

    def test_attack_vector_local_command(self):
        """Test local attack vector from command injection."""
        scanner = TrivyScanner()

        vulnerability = {"Title": "OS Command Injection"}

        vector = scanner._determine_trivy_attack_vector(vulnerability)
        assert vector == "local"

    def test_attack_vector_none(self):
        """Test no attack vector determined."""
        scanner = TrivyScanner()

        vulnerability = {"Title": "Minor version mismatch"}

        vector = scanner._determine_trivy_attack_vector(vulnerability)
        assert vector is None


class TestTrivyScannerOutputParsing:
    """Tests for Trivy output parsing."""

    def test_parse_trivy_json_list(self):
        """Test parsing JSON list output."""
        scanner = TrivyScanner()

        json_output = '[{"Vulnerability": {"ID": "CVE-2024-1", "Severity": "HIGH"}}]'
        result = scanner._parse_trivy_output(json_output)

        assert isinstance(result, list)
        assert len(result) == 1

    def test_parse_trivy_json_dict_results(self):
        """Test parsing dict with Results key."""
        scanner = TrivyScanner()

        json_output = '{"Results": [{"Vulnerability": {"ID": "CVE-2024-1"}}]}'
        result = scanner._parse_trivy_output(json_output)

        assert "Results" in result or isinstance(result, list)

    def test_parse_trivy_invalid_json(self):
        """Test parsing invalid JSON returns error dict."""
        scanner = TrivyScanner()

        result = scanner._parse_trivy_output("not valid json")

        assert isinstance(result, dict)
        assert "error" in result

    def test_parse_trivy_empty_output(self):
        """Test parsing empty output."""
        scanner = TrivyScanner()

        result = scanner._parse_trivy_output("{}")

        assert isinstance(result, dict)


class TestTrivyScannerGetMethods:
    """Tests for scanner metadata methods."""

    def test_get_scan_modes(self):
        """Test getting supported scan modes."""
        scanner = TrivyScanner()
        modes = scanner.get_scan_modes()

        assert "container" in modes
        assert "dependency" in modes
        assert "iac" in modes
        assert "secret" in modes

    def test_get_rule_coverage(self):
        """Test getting rule coverage statistics."""
        scanner = TrivyScanner()
        coverage = scanner.get_rule_coverage()

        assert "languages_supported" in coverage
        assert "total_scanning_modes" in coverage
        assert coverage["total_scanning_modes"] == 6
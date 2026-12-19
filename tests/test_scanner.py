"""Unit tests for Scanner module."""

import pytest
from src.ares.scanner.scanner import Scanner, ScanConfig, ScanResult


def test_scanner_initialization():
    """Test scanner initialization."""
    scanner = Scanner()
    assert scanner is not None


def test_create_scan_config():
    """Test creating scan configuration."""
    config = ScanConfig(
        repo_url="https://github.com/test/repo",
        branch="main",
        scan_types=["sast", "dependency"]
    )
    assert config.repo_url == "https://github.com/test/repo"
    assert config.branch == "main"
    assert "sast" in config.scan_types


def test_scan_result_creation():
    """Test scan result creation."""
    result = ScanResult(
        scan_id="scan-123",
        status="completed",
        findings_count=5,
        duration_seconds=120
    )
    assert result.scan_id == "scan-123"
    assert result.status == "completed"
    assert result.findings_count == 5

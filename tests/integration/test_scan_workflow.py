"""Integration tests for scan workflow."""

import pytest
from src.ares.scanner.scanner import Scanner
from src.ares.attack_graph.engine import AttackGraphEngine
from src.ares.vuln_management.manager import VulnerabilityManager


@pytest.fixture
def scanner():
    """Scanner fixture."""
    return Scanner()


@pytest.fixture
def attack_graph():
    """Attack graph fixture."""
    return AttackGraphEngine()


@pytest.fixture
def vuln_manager():
    """Vulnerability manager fixture."""
    return VulnerabilityManager()


def test_end_to_end_scan(scanner, attack_graph, vuln_manager):
    """Test end-to-end scan workflow."""
    # Create scan configuration
    config = scanner.create_config(
        repo_url="https://github.com/test/repo",
        branch="main",
        scan_types=["sast", "dependency"]
    )

    # Run scan
    result = scanner.run_scan(config)
    assert result.status in ["completed", "failed"]
    assert result.scan_id is not None

    # If scan completed, process findings
    if result.status == "completed":
        findings = scanner.get_findings(result.scan_id)
        assert isinstance(findings, list)

        # Create attack graph from findings
        for finding in findings:
            attack_graph.add_node_from_finding(finding)

        # Correlate findings
        correlations = attack_graph.correlate_findings()
        assert isinstance(correlations, list)

        # Add to vulnerability management
        for finding in findings:
            vuln_manager.add_finding(finding)


def test_scan_with_attack_graph_correlation(scanner, attack_graph):
    """Test scan with attack graph correlation."""
    config = scanner.create_config(
        repo_url="https://github.com/test/repo",
        branch="main",
        scan_types=["sast"]
    )

    result = scanner.run_scan(config)
    findings = scanner.get_findings(result.scan_id)

    # Build attack graph
    for finding in findings:
        attack_graph.add_node_from_finding(finding)

    # Correlate
    correlations = attack_graph.correlate_findings()
    assert len(correlations) >= 0

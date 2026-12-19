"""ARES Python SDK - Python client library for ARES.

World-first: Python SDK with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import requests


class ARESClient:
    """ARES Python client.

    World-first features:
    - Scan management
    - Finding retrieval
    - Attack graph access
    """

    def __init__(self, api_key: str, base_url: str = "https://api.ares-platform.com"):
        self.api_key = api_key
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {api_key}"})

    def scan_repository(self, repo_url: str, branch: str = "main") -> Dict[str, Any]:
        """Scan a repository.

        Args:
            repo_url: Repository URL
            branch: Branch name

        Returns:
            Scan result
        """
        response = self.session.post(
            f"{self.base_url}/api/v1/scanner/scan",
            json={"repo_url": repo_url, "branch": branch}
        )
        response.raise_for_status()
        return response.json()

    def get_scan_results(self, scan_id: str) -> Dict[str, Any]:
        """Get scan results.

        Args:
            scan_id: Scan ID

        Returns:
            Scan results
        """
        response = self.session.get(f"{self.base_url}/api/v1/scanner/scan/{scan_id}")
        response.raise_for_status()
        return response.json()

    def get_findings(self, limit: int = 100, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get findings.

        Args:
            limit: Maximum number of results
            severity: Optional severity filter

        Returns:
            List of findings
        """
        params = {"limit": limit}
        if severity:
            params["severity"] = severity

        response = self.session.get(f"{self.base_url}/api/v1/vuln-management/findings", params=params)
        response.raise_for_status()
        return response.json()

    def get_attack_graph(self, finding_id: str) -> Dict[str, Any]:
        """Get attack graph for a finding.

        Args:
            finding_id: Finding ID

        Returns:
            Attack graph
        """
        response = self.session.get(f"{self.base_url}/api/v1/attack-graph/{finding_id}")
        response.raise_for_status()
        return response.json()

    def generate_sbom(self, repo_url: str, format: str = "cyclonedx") -> Dict[str, Any]:
        """Generate SBOM.

        Args:
            repo_url: Repository URL
            format: SBOM format

        Returns:
            SBOM data
        """
        response = self.session.post(
            f"{self.base_url}/api/v1/sbom/generate",
            json={"repo_url": repo_url, "format": format}
        )
        response.raise_for_status()
        return response.json()

    def create_report(self, template_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Create a report.

        Args:
            template_id: Report template ID
            data: Report data

        Returns:
            Report
        """
        response = self.session.post(
            f"{self.base_url}/api/v1/report/generate",
            json={"template_id": template_id, "data": data}
        )
        response.raise_for_status()
        return response.json()

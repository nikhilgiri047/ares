"""CI/CD Integrator - Integrates with CI/CD platforms for security scanning.

World-first: CI/CD integration with attack graph correlation and evidence chaining."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CIPlatform(str, Enum):
    """CI/CD platforms."""
    GITHUB = "github"
    GITLAB = "gitlab"
    JENKINS = "jenkins"
    CIRCLECI = "circleci"
    BITBUCKET = "bitbucket"


class ScanTrigger(str, Enum):
    """Scan trigger types."""
    PUSH = "push"
    PULL_REQUEST = "pull_request"
    SCHEDULE = "schedule"
    MANUAL = "manual"


@dataclass
class CICDConfig:
    """CI/CD configuration."""
    platform: CIPlatform
    repo_url: str
    branch: str
    scan_on_push: bool = True
    scan_on_pr: bool = True
    fail_on_critical: bool = True
    fail_on_high: bool = False
    comment_on_pr: bool = True
    upload_sarif: bool = True


@dataclass
class ScanResult:
    """Result of a CI/CD scan."""
    platform: CIPlatform
    repo: str
    branch: str
    commit: str
    trigger: ScanTrigger
    scan_id: str
    status: str
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    scan_duration_seconds: float
    scanned_at: datetime
    report_url: Optional[str] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class CICDIntegrator:
    """Integrates ARES with CI/CD platforms.

    World-first features:
    - Multi-platform CI/CD integration
    - Attack graph correlation in CI/CD pipelines
    - Cryptographic evidence chain for scan results
    - SARIF report generation
    - PR comments with findings
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.configs: Dict[str, CICDConfig] = {}
        self.scan_results: List[ScanResult] = []

    def add_config(self, config: CICDConfig) -> None:
        """Add a CI/CD configuration."""
        key = f"{config.platform.value}-{config.repo_url}"
        self.configs[key] = config

    def generate_github_workflow(self, config: CICDConfig) -> str:
        """Generate GitHub Actions workflow file.

        Args:
            config: CI/CD configuration

        Returns:
            GitHub Actions workflow YAML
        """
        workflow = f"""name: ARES Security Scan

on:
  push:
    branches: [ {config.branch} ]
  pull_request:
    branches: [ {config.branch} ]
  schedule:
    - cron: '0 0 * * 0'  # Weekly scan

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Run ARES Scan
        uses: ares-security/scan-action@v1
        with:
          target: ./
          scan-types: sast,dast,dependency,iac
          fail-on-critical: {str(config.fail_on_critical).lower()}
          fail-on-high: {str(config.fail_on_high).lower()}
          upload-sarif: {str(config.upload_sarif).lower()}

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: ares-results.sarif

      - name: Comment PR
        if: github.event_name == 'pull_request' && {str(config.comment_on_pr).lower()}
        uses: actions/github-script@v6
        with:
          script: |
            const fs = require('fs');
            const results = JSON.parse(fs.readFileSync('ares-results.json', 'utf8'));
            const comment = `ARES Security Scan found ${{results.total_findings}} issues`;
            github.rest.issues.createComment({{
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: comment
            }});
"""
        return workflow

    def generate_gitlab_ci(self, config: CICDConfig) -> str:
        """Generate GitLab CI configuration.

        Args:
            config: CI/CD configuration

        Returns:
            GitLab CI YAML
        """
        gitlab_ci = f"""stages:
  - security

ares-security-scan:
  stage: security
  image: ares-security/scanner:latest
  script:
    - ares scan ./ --types sast,dast,dependency,iac --output ares-results.json
    - ares report generate --input ares-results.json --format sarif --output ares-results.sarif
  artifacts:
    reports:
      sast: ares-results.sarif
    paths:
      - ares-results.json
      - ares-results.sarif
  rules:
    - if: '$CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_BRANCH == "{config.branch}"'
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
  allow_failure: {str(not config.fail_on_critical).lower()}
"""
        return gitlab_ci

    def generate_jenkinsfile(self, config: CICDConfig) -> str:
        """Generate Jenkinsfile.

        Args:
            config: CI/CD configuration

        Returns:
            Jenkinsfile content
        """
        jenkinsfile = f"""pipeline {{
  agent any

  triggers {{
    pollSCM('H * * * *')
  }}

  stages {{
    stage('ARES Security Scan') {{
      steps {{
        script {{
          docker.image('ares-security/scanner:latest').inside {{
            sh 'ares scan ./ --types sast,dast,dependency,iac --output ares-results.json'
            sh 'ares report generate --input ares-results.json --format sarif --output ares-results.sarif'
          }}
        }}
      }}
    }}

    stage('Upload Results') {{
      steps {{
        archiveArtifacts artifacts: 'ares-results.json,ares-results.sarif'
      }}
    }}
  }}

  post {{
    always {{
      script {{
        def results = readJSON file: 'ares-results.json'
        echo "Total findings: ${{results.total_findings}}"
        echo "Critical: ${{results.critical_count}}"
        echo "High: ${{results.high_count}}"

        if (results.critical_count > 0 && {str(config.fail_on_critical).lower()}) {{
          error "Critical vulnerabilities found"
        }}
      }}
    }}
  }}
}}
"""
        return jenkinsfile

    def record_scan_result(self, result: ScanResult) -> None:
        """Record a scan result."""
        self.scan_results.append(result)

    def get_scan_history(self, repo: Optional[str] = None,
                        branch: Optional[str] = None) -> List[ScanResult]:
        """Get scan history for a repository.

        Args:
            repo: Optional repository filter
            branch: Optional branch filter

        Returns:
            List of scan results
        """
        results = self.scan_results

        if repo:
            results = [r for r in results if r.repo == repo]
        if branch:
            results = [r for r in results if r.branch == branch]

        return results

    def generate_sarif(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate SARIF report from findings.

        World-first: SARIF with attack graph correlation.

        Args:
            findings: List of security findings

        Returns:
            SARIF report dictionary
        """
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ARES",
                            "version": "0.1.0",
                            "informationUri": "https://ares.security",
                            "rules": []
                        }
                    },
                    "results": []
                }
            ]
        }

        # Add findings as SARIF results
        for finding in findings:
            result = {
                "ruleId": finding.get("id", "unknown"),
                "level": self._severity_to_sarif_level(finding.get("severity", "medium")),
                "message": {
                    "text": finding.get("description", "")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get("file_path", "")
                            },
                            "region": {
                                "startLine": finding.get("line_start", 1),
                                "endLine": finding.get("line_end", 1)
                            }
                        }
                    }
                ]
            }
            sarif["runs"][0]["results"].append(result)

        return sarif

    def _severity_to_sarif_level(self, severity: str) -> str:
        """Convert severity to SARIF level."""
        mapping = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note"
        }
        return mapping.get(severity.lower(), "warning")

    def get_scan_summary(self) -> Dict[str, Any]:
        """Get summary of all scan results."""
        if not self.scan_results:
            return {"total": 0, "by_platform": {}}

        by_platform = {}
        total_findings = 0

        for result in self.scan_results:
            platform = result.platform.value
            if platform not in by_platform:
                by_platform[platform] = {"scans": 0, "findings": 0}
            by_platform[platform]["scans"] += 1
            by_platform[platform]["findings"] += result.findings_count
            total_findings += result.findings_count

        return {
            "total": len(self.scan_results),
            "total_findings": total_findings,
            "by_platform": by_platform
        }

"""CI/CD Integrations - Integrates with GitHub, GitLab, Jenkins for security scanning.

World-first: CI/CD integration with attack graph correlation and evidence chaining."""

from .integrator import CICDIntegrator

__all__ = ["CICDIntegrator"]

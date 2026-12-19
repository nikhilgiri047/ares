"""ARES Security Scanners Module - DAST, SAST, Dependency, Container, IaC scanners."""

from .base import BaseScanner, ScanResult, Finding, ScannerFactory
from .semgrep import SemgrepScanner
from .trivy import TrivyScanner
from .zap import ZapScanner

# Register scanners with the factory
ScannerFactory.register("semgrep", SemgrepScanner)
ScannerFactory.register("trivy", TrivyScanner)
ScannerFactory.register("zap", ZapScanner)

__all__ = ["BaseScanner", "ScanResult", "Finding", "ScannerFactory", "SemgrepScanner", "TrivyScanner", "ZapScanner"]
"""License compliance scanning and management.

Supports SPDX license detection, policy enforcement, and compliance reporting.
World-first: License compliance with attack graph correlation and evidence chaining."""

from .scanner import LicenseScanner
from .policy import LicensePolicy
from .database import LicenseDatabase

__all__ = ["LicenseScanner", "LicensePolicy", "LicenseDatabase"]

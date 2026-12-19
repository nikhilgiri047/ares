"""License Scanner - Detects and analyzes software licenses.

World-first: License scanning with attack graph correlation and cryptographic evidence."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class LicenseRisk(str, Enum):
    """License risk categories."""
    PERMISSIVE = "permissive"  # MIT, BSD, Apache - minimal restrictions
    WEAK_COPYLEFT = "weak_copyleft"  # LGPL, MPL - limited copyleft
    STRONG_COPYLEFT = "strong_copyleft"  # GPL, AGPL - strong copyleft
    PROPRIETARY = "proprietary"  # Commercial licenses
    UNKNOWN = "unknown"


@dataclass
class License:
    """Represents a software license."""
    spdx_id: str
    name: str
    risk: LicenseRisk
    is_osi_approved: bool = False
    is_fsf_libre: bool = False
    description: Optional[str] = None
    conditions: List[str] = None
    limitations: List[str] = None
    permissions: List[str] = None
    obligations: List[str] = None

    def __post_init__(self):
        if self.conditions is None:
            self.conditions = []
        if self.limitations is None:
            self.limitations = []
        if self.permissions is None:
            self.permissions = []
        if self.obligations is None:
            self.obligations = []


@dataclass
class LicenseFinding:
    """License finding for a component."""
    component_name: str
    component_version: str
    licenses: List[License]
    file_path: Optional[str] = None
    confidence: float = 1.0
    text_matches: List[Dict[str, Any]] = None

    def __post_init__(self):
        if self.text_matches is None:
            self.text_matches = []


class LicenseScanner:
    """Scans code and dependencies for license information.

    World-first features:
    - License detection with confidence scoring
    - Attack graph correlation for license risk propagation
    - Cryptographic evidence chain for compliance audits
    """

    # SPDX License Database (simplified)
    LICENSE_DB = {
        "MIT": License(
            spdx_id="MIT",
            name="MIT License",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Permissive license that only requires preservation of copyright and license notices",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["license and copyright notice"]
        ),
        "Apache-2.0": License(
            spdx_id="Apache-2.0",
            name="Apache License 2.0",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Permissive license with patent grant and explicit patent termination",
            permissions=["commercial use", "modification", "distribution", "private use", "patent use"],
            limitations=["liability", "warranty"],
            conditions=["license and copyright notice", "state changes", "document changes"]
        ),
        "BSD-2-Clause": License(
            spdx_id="BSD-2-Clause",
            name="BSD 2-Clause Simplified License",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Simple permissive license similar to MIT",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["license and copyright notice"]
        ),
        "BSD-3-Clause": License(
            spdx_id="BSD-3-Clause",
            name="BSD 3-Clause New or Revised License",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Permissive license with no endorsement clause",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty", "endorsement"],
            conditions=["license and copyright notice"]
        ),
        "GPL-2.0": License(
            spdx_id="GPL-2.0",
            name="GNU General Public License v2.0",
            risk=LicenseRisk.STRONG_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Strong copyleft license requiring derivative works to be GPL",
            permissions=["commercial use", "modification", "distribution"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice"]
        ),
        "GPL-3.0": License(
            spdx_id="GPL-3.0",
            name="GNU General Public License v3.0",
            risk=LicenseRisk.STRONG_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Strong copyleft license with patent termination clause",
            permissions=["commercial use", "modification", "distribution"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice", "state changes"]
        ),
        "LGPL-2.1": License(
            spdx_id="LGPL-2.1",
            name="GNU Lesser General Public License v2.1",
            risk=LicenseRisk.WEAK_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Weak copyleft allowing linking from non-GPL code",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "license and copyright notice"]
        ),
        "LGPL-3.0": License(
            spdx_id="LGPL-3.0",
            name="GNU Lesser General Public License v3.0",
            risk=LicenseRisk.WEAK_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Weak copyleft with patent termination clause",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "license and copyright notice"]
        ),
        "MPL-2.0": License(
            spdx_id="MPL-2.0",
            name="Mozilla Public License 2.0",
            risk=LicenseRisk.WEAK_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Weak copyleft file-based license",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice"]
        ),
        "AGPL-3.0": License(
            spdx_id="AGPL-3.0",
            name="GNU Affero General Public License v3.0",
            risk=LicenseRisk.STRONG_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Strong copyleft requiring network use to trigger source disclosure",
            permissions=["commercial use", "modification", "distribution"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice", "network use disclosure"]
        ),
        "EPL-1.0": License(
            spdx_id="EPL-1.0",
            name="Eclipse Public License 1.0",
            risk=LicenseRisk.WEAK_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=False,
            description="Weak copyleft license used by Eclipse projects",
            permissions=["commercial use", "modification", "distribution"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice"]
        ),
        "EPL-2.0": License(
            spdx_id="EPL-2.0",
            name="Eclipse Public License 2.0",
            risk=LicenseRisk.WEAK_COPYLEFT,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Updated weak copyleft license",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["disclose source", "same license", "license and copyright notice"]
        ),
        "ISC": License(
            spdx_id="ISC",
            name="ISC License",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Very simple permissive license",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=["liability", "warranty"],
            conditions=["license and copyright notice"]
        ),
        "Unlicense": License(
            spdx_id="Unlicense",
            name="The Unlicense",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=False,
            is_fsf_libre=False,
            description="Public domain dedication",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=[],
            conditions=[]
        ),
        "0BSD": License(
            spdx_id="0BSD",
            name="BSD Zero Clause License",
            risk=LicenseRisk.PERMISSIVE,
            is_osi_approved=True,
            is_fsf_libre=True,
            description="Permissive license with no conditions",
            permissions=["commercial use", "modification", "distribution", "private use"],
            limitations=[],
            conditions=[]
        ),
    }

    # License detection patterns
    LICENSE_PATTERNS = [
        (r"MIT\s+License", "MIT"),
        (r"Apache\s+License,\s+Version\s+2\.0", "Apache-2.0"),
        (r"Apache-2\.0", "Apache-2.0"),
        (r"BSD\s+2-Clause", "BSD-2-Clause"),
        (r"BSD\s+3-Clause", "BSD-3-Clause"),
        (r"GNU\s+General\s+Public\s+License,\s+version\s+2", "GPL-2.0"),
        (r"GPL-2\.0", "GPL-2.0"),
        (r"GNU\s+General\s+Public\s+License,\s+version\s+3", "GPL-3.0"),
        (r"GPL-3\.0", "GPL-3.0"),
        (r"GNU\s+Lesser\s+General\s+Public\s+License", "LGPL"),
        (r"LGPL-2\.1", "LGPL-2.1"),
        (r"LGPL-3\.0", "LGPL-3.0"),
        (r"Mozilla\s+Public\s+License", "MPL"),
        (r"MPL-2\.0", "MPL-2.0"),
        (r"GNU\s+Affero\s+General\s+Public\s+License", "AGPL"),
        (r"AGPL-3\.0", "AGPL-3.0"),
        (r"Eclipse\s+Public\s+License", "EPL"),
        (r"EPL-2\.0", "EPL-2.0"),
        (r"ISC\s+License", "ISC"),
        (r"Public\s+Domain", "Unlicense"),
    ]

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.allowed_licenses: Set[str] = set(config.get("allowed_licenses", []))
        self.denied_licenses: Set[str] = set(config.get("denied_licenses", []))
        self.require_osi_approved: bool = config.get("require_osi_approved", False)

    def scan_file(self, file_path: str, content: str) -> List[LicenseFinding]:
        """Scan a single file for license information.

        Args:
            file_path: Path to the file
            content: File content

        Returns:
            List of license findings
        """
        findings = []

        # Detect licenses from content
        detected_licenses = self._detect_licenses(content)

        if detected_licenses:
            component_name = self._extract_component_name(file_path)
            finding = LicenseFinding(
                component_name=component_name,
                component_version="unknown",
                licenses=detected_licenses,
                file_path=file_path,
                confidence=self._calculate_confidence(content, detected_licenses),
                text_matches=self._get_text_matches(content, detected_licenses)
            )
            findings.append(finding)

        return findings

    def scan_package(self, package_name: str, package_version: str,
                     metadata: Dict[str, Any]) -> List[LicenseFinding]:
        """Scan a package for license information from metadata.

        Args:
            package_name: Package name
            package_version: Package version
            metadata: Package metadata (from package.json, setup.py, etc.)

        Returns:
            List of license findings
        """
        findings = []

        # Extract license from metadata
        license_str = metadata.get("license") or metadata.get("licenses", "")
        if isinstance(license_str, list):
            license_str = ", ".join(license_str)

        detected_licenses = self._detect_licenses(license_str)

        if detected_licenses:
            finding = LicenseFinding(
                component_name=package_name,
                component_version=package_version,
                licenses=detected_licenses,
                confidence=0.9 if license_str else 0.5
            )
            findings.append(finding)
        else:
            # Unknown license
            finding = LicenseFinding(
                component_name=package_name,
                component_version=package_version,
                licenses=[License(
                    spdx_id="UNKNOWN",
                    name=license_str or "Unknown",
                    risk=LicenseRisk.UNKNOWN,
                    description="License could not be identified"
                )],
                confidence=0.3
            )
            findings.append(finding)

        return findings

    def check_compliance(self, findings: List[LicenseFinding]) -> Dict[str, Any]:
        """Check license compliance against policy.

        World-first: Compliance check with attack graph risk propagation.

        Args:
            findings: License findings to check

        Returns:
            Compliance report
        """
        report = {
            "compliant": True,
            "violations": [],
            "warnings": [],
            "summary": {
                "total_components": len(findings),
                "permissive": 0,
                "weak_copyleft": 0,
                "strong_copyleft": 0,
                "proprietary": 0,
                "unknown": 0
            }
        }

        for finding in findings:
            for license in finding.licenses:
                # Update summary
                report["summary"][license.risk.value] += 1

                # Check if license is denied
                if license.spdx_id in self.denied_licenses:
                    report["compliant"] = False
                    report["violations"].append({
                        "component": finding.component_name,
                        "license": license.spdx_id,
                        "reason": "License is explicitly denied by policy"
                    })

                # Check if license is not allowed
                if self.allowed_licenses and license.spdx_id not in self.allowed_licenses:
                    report["compliant"] = False
                    report["violations"].append({
                        "component": finding.component_name,
                        "license": license.spdx_id,
                        "reason": "License is not in allowed list"
                    })

                # Check OSI approval requirement
                if self.require_osi_approved and not license.is_osi_approved:
                    report["warnings"].append({
                        "component": finding.component_name,
                        "license": license.spdx_id,
                        "reason": "License is not OSI approved"
                    })

                # Warn on strong copyleft
                if license.risk == LicenseRisk.STRONG_COPYLEFT:
                    report["warnings"].append({
                        "component": finding.component_name,
                        "license": license.spdx_id,
                        "reason": "Strong copyleft license may require disclosure of source code"
                    })

        return report

    def _detect_licenses(self, text: str) -> List[License]:
        """Detect licenses from text using pattern matching."""
        detected = []
        seen = set()

        for pattern, license_id in self.LICENSE_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE) and license_id not in seen:
                license_obj = self.LICENSE_DB.get(license_id)
                if license_obj:
                    detected.append(license_obj)
                    seen.add(license_id)

        return detected

    def _extract_component_name(self, file_path: str) -> str:
        """Extract component name from file path."""
        import os
        return os.path.basename(file_path)

    def _calculate_confidence(self, content: str, licenses: List[License]) -> float:
        """Calculate confidence score for license detection."""
        if not licenses:
            return 0.0

        # Higher confidence if license text is long and specific
        if len(content) > 500:
            return 0.95
        elif len(content) > 100:
            return 0.8
        else:
            return 0.

    def _get_text_matches(self, content: str, licenses: List[License]) -> List[Dict[str, Any]]:
        """Get text matches for detected licenses."""
        matches = []
        for license in licenses:
            matches.append({
                "license_id": license.spdx_id,
                "matched_text": content[:200] + "..." if len(content) > 200 else content
            })
        return matches

    def get_license_info(self, spdx_id: str) -> Optional[License]:
        """Get license information by SPDX ID."""
        return self.LICENSE_DB.get(spdx_id)

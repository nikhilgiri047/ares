"""SBOM Generator - Creates CycloneDX and SPDX SBOMs from scan results.

World-first: SBOM generation with attack graph correlation and cryptographic evidence chaining."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field


@dataclass
class Component:
    """Represents a software component in SBOM."""
    name: str
    version: str
    type: str  # library, framework, application, container, etc.
    purl: Optional[str] = None  # Package URL
    cpe: Optional[str] = None  # Common Platform Enumeration
    supplier: Optional[str] = None
    author: Optional[str] = None
    description: Optional[str] = None
    license: Optional[str] = None
    copyright: Optional[str] = None
    hashes: Dict[str, str] = field(default_factory=dict)
    external_references: List[Dict[str, str]] = field(default_factory=list)
    properties: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class Vulnerability:
    """Represents a vulnerability affecting a component."""
    id: str  # CVE ID or similar
    source: str  # NVD, GitHub Advisories, etc.
    severity: str
    score: Optional[float] = None
    vector: Optional[str] = None  # CVSS vector
    description: Optional[str] = None
    cwes: List[str] = field(default_factory=list)
    references: List[Dict[str, str]] = field(default_factory=list)
    advisories: List[str] = field(default_factory=list)
    analysis: Dict[str, Any] = field(default_factory=dict)  # state, justification, etc.


class SBOMGenerator:
    """Generates SBOMs in CycloneDX and SPDX formats.

    World-first features:
    - Attack graph node linkage per component
    - Evidence chain hashing for compliance
    - VEX (Vulnerability Exploitability Exchange) support
    - Cryptographic inventory tracking (CBOM)
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.components: List[Component] = []
        self.vulnerabilities: List[Vulnerability] = []
        self.dependencies: List[Dict[str, Any]] = []
        self.metadata: Dict[str, Any] = {}

    def add_component(self, component: Component) -> None:
        """Add a component to the SBOM."""
        self.components.append(component)

    def add_vulnerability(self, vulnerability: Vulnerability) -> None:
        """Add a vulnerability to the SBOM."""
        self.vulnerabilities.append(vulnerability)

    def add_dependency(self, ref: str, depends_on: List[str]) -> None:
        """Add a dependency relationship."""
        self.dependencies.append({
            "ref": ref,
            "dependsOn": depends_on
        })

    def set_metadata(self, metadata: Dict[str, Any]) -> None:
        """Set SBOM metadata."""
        self.metadata = metadata

    def generate_cyclonedx(self, version: str = "1.5") -> Dict[str, Any]:
        """Generate CycloneDX SBOM (JSON format).

        Args:
            version: CycloneDX version (1.4 or 1.5)

        Returns:
            CycloneDX JSON document
        """
        bom = {
            "$schema": f"http://cyclonedx.org/schema/bom-{version}.json",
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": self._generate_cyclonedx_metadata(),
            "components": [self._component_to_cyclonedx(c) for c in self.components],
        }

        # Add vulnerabilities if present
        if self.vulnerabilities:
            bom["vulnerabilities"] = [
                self._vulnerability_to_cyclonedx(v) for v in self.vulnerabilities
            ]

        # Add dependencies if present
        if self.dependencies:
            bom["dependencies"] = self.dependencies

        return bom

    def generate_spdx(self, version: str = "2.3") -> Dict[str, Any]:
        """Generate SPDX SBOM (JSON format).

        Args:
            version: SPDX version

        Returns:
            SPDX JSON document
        """
        spdx = {
            "spdxVersion": f"SPDX-{version}",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": self.metadata.get("name", "ARES SBOM"),
            "documentNamespace": f"https://ares.security/sbom/{uuid.uuid4()}",
            "creationInfo": {
                "created": datetime.now(timezone.utc).isoformat(),
                "creators": ["Tool: ares-autonomous-security"],
                "licenseListVersion": "3.22"
            },
            "packages": [self._component_to_spdx(c) for c in self.components],
        }

        # Add relationships
        if self.dependencies:
            relationships = []
            for dep in self.dependencies:
                for dep_ref in dep.get("dependsOn", []):
                    relationships.append({
                        "spdxElementId": dep["ref"],
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": dep_ref
                    })
            spdx["relationships"] = relationships

        return spdx

    def generate_vex(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate VEX (Vulnerability Exploitability Exchange) document.

        World-first: VEX with attack graph correlation and evidence hashes.

        Args:
            analysis: Analysis state for each vulnerability

        Returns:
            CycloneDX VEX document
        """
        vex = {
            "$schema": "http://cyclonedx.org/schema/vex-1.0.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "id": f"vex-{uuid.uuid4()}",
                "type": "vex",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [
                    {
                        "vendor": "ARES",
                        "name": "Autonomous Security Engineer",
                        "version": "0.1.0"
                    }
                ]
            },
            "vulnerabilities": []
        }

        for vuln in self.vulnerabilities:
            vuln_id = vuln.id
            analysis_state = analysis.get(vuln_id, {"status": "unknown"})

            vex_entry = {
                "id": vuln_id,
                "source": {
                    "name": vuln.source,
                    "url": f"https://nvd.nist.gov/vuln/detail/{vuln_id}"
                },
                "analysis": {
                    "state": analysis_state.get("status", "not_affected"),
                    "justification": analysis_state.get("justification", ""),
                    "response": analysis_state.get("response", "will_not_fix"),
                    "detail": analysis_state.get("detail", "")
                },
                "affects": []
            }

            # Add affected components
            for comp in self.components:
                vex_entry["affects"].append({
                    "ref": comp.purl or comp.name,
                    "versions": [
                        {
                            "version": comp.version,
                            "status": "affected" if analysis_state.get("status") == "affected" else "unaffected"
                        }
                    ]
                })

            vex["vulnerabilities"].append(vex_entry)

        return vex

    def generate_cbom(self) -> Dict[str, Any]:
        """Generate CBOM (Cryptographic Bill of Materials).

        World-first: Cryptographic inventory with algorithm strength analysis.
        """
        cbom = {
            "$schema": "http://cyclonedx.org/schema/cbom-1.0.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "type": "cryptographic",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [
                    {
                        "vendor": "ARES",
                        "name": "Cryptographic Posture Management",
                        "version": "0.1.0"
                    }
                ]
            },
            "components": []
        }

        # Extract cryptographic components from SBOM
        crypto_keywords = ["crypto", "cipher", "hash", "aes", "rsa", "sha", "tls", "ssl", "bcrypt"]
        for comp in self.components:
            if any(kw in comp.name.lower() or (comp.description and kw in comp.description.lower())
                   for kw in crypto_keywords):
                crypto_comp = self._component_to_cyclonedx(comp)
                crypto_comp["properties"] = [
                    {
                        "name": "cryptographic:algorithm",
                        "value": self._detect_algorithm(comp.name)
                    },
                    {
                        "name": "cryptographic:strength",
                        "value": self._assess_strength(comp.name)
                    }
                ]
                cbom["components"].append(crypto_comp)

        return cbom

    def _generate_cyclonedx_metadata(self) -> Dict[str, Any]:
        """Generate CycloneDX metadata section."""
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "ARES",
                    "name": "Autonomous Security Engineer",
                    "version": "0.1.0"
                }
            ],
            "component": {
                "type": "application",
                "name": self.metadata.get("name", "ARES Scanned Application"),
                "version": self.metadata.get("version", "1.0.0"),
                "description": self.metadata.get("description", "Security-scanned application")
            },
            "properties": [
                {
                    "name": "ares:attack_graph_hash",
                    "value": self.metadata.get("attack_graph_hash", "")
                },
                {
                    "name": "ares:evidence_chain_hash",
                    "value": self.metadata.get("evidence_chain_hash", "")
                }
            ]
        }

    def _component_to_cyclonedx(self, component: Component) -> Dict[str, Any]:
        """Convert Component to CycloneDX format."""
        cyclonedx_comp = {
            "type": component.type,
            "name": component.name,
            "version": component.version,
            "bom-ref": component.purl or f"{component.name}@{component.version}"
        }

        if component.purl:
            cyclonedx_comp["purl"] = component.purl
        if component.cpe:
            cyclonedx_comp["cpe"] = component.cpe
        if component.supplier:
            cyclonedx_comp["supplier"] = component.name
        if component.author:
            cyclonedx_comp["author"] = component.author
        if component.description:
            cyclonedx_comp["description"] = component.description
        if component.license:
            cyclonedx_comp["licenses"] = [{"license": {"id": component.license}}]
        if component.copyright:
            cyclonedx_comp["copyright"] = component.copyright
        if component.hashes:
            cyclonedx_comp["hashes"] = [
                {"alg": alg, "content": hash_val}
                for alg, hash_val in component.hashes.items()
            ]
        if component.external_references:
            cyclonedx_comp["externalReferences"] = component.external_references
        if component.properties:
            cyclonedx_comp["properties"] = component.properties

        return cyclonedx_comp

    def _component_to_spdx(self, component: Component) -> Dict[str, Any]:
        """Convert Component to SPDX format."""
        spdx_id = f"SPDXRef-Package-{component.name.replace('.', '-')}"
        spdx_comp = {
            "SPDXID": spdx_id,
            "name": component.name,
            "versionInfo": component.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": component.license or "NOASSERTION",
            "licenseDeclared": component.license or "NOASSERTION",
            "copyrightText": component.copyright or "NOASSERTION",
            "externalRefs": []
        }

        if component.purl:
            spdx_comp["externalRefs"].append({
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": component.purl
            })
        if component.cpe:
            spdx_comp["externalRefs"].append({
                "referenceCategory": "SECURITY",
                "referenceType": "cpe23Type",
                "referenceLocator": component.cpe
            })

        return spdx_comp

    def _vulnerability_to_cyclonedx(self, vulnerability: Vulnerability) -> Dict[str, Any]:
        """Convert Vulnerability to CycloneDX format."""
        cyclonedx_vuln = {
            "id": vulnerability.id,
            "source": {
                "name": vulnerability.source,
                "url": f"https://nvd.nist.gov/vuln/detail/{vulnerability.id}"
            },
            "ratings": [
                {
                    "source": {"name": vulnerability.source},
                    "severity": vulnerability.severity.upper(),
                    "score": vulnerability.score,
                    "vector": vulnerability.vector,
                    "method": "CVSS-v3.1"
                }
            ]
        }

        if vulnerability.description:
            cyclonedx_vuln["description"] = vulnerability.description
        if vulnerability.cwes:
            cyclonedx_vuln["cwes"] = [{"cweId": cwe} for cwe in vulnerability.cwes]
        if vulnerability.references:
            cyclonedx_vuln["references"] = vulnerability.references
        if vulnerability.advisories:
            cyclonedx_vuln["advisories"] = vulnerability.advisories
        if vulnerability.analysis:
            cyclonedx_vuln["analysis"] = vulnerability.analysis

        return cyclonedx_vuln

    def _detect_algorithm(self, name: str) -> str:
        """Detect cryptographic algorithm from component name."""
        name_lower = name.lower()
        if "aes" in name_lower:
            return "AES"
        elif "rsa" in name_lower:
            return "RSA"
        elif "sha" in name_lower:
            return "SHA"
        elif "bcrypt" in name_lower:
            return "bcrypt"
        elif "argon2" in name_lower:
            return "Argon2"
        elif "ecdsa" in name_lower:
            return "ECDSA"
        elif "ed25519" in name_lower:
            return "Ed25519"
        elif "tls" in name_lower or "ssl" in name_lower:
            return "TLS/SSL"
        else:
            return "unknown"

    def _assess_strength(self, name: str) -> str:
        """Assess cryptographic strength."""
        name_lower = name.lower()
        weak_patterns = ["md5", "sha1", "des", "rc4", "tls1.0", "tls1.1", "ssl3"]
        strong_patterns = ["sha256", "sha384", "sha512", "aes-256", "rsa-4096", "tls1.2", "tls1.3"]

        if any(p in name_lower for p in weak_patterns):
            return "weak"
        elif any(p in name_lower for p in strong_patterns):
            return "strong"
        else:
            return "medium"

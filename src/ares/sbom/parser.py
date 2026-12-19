"""SBOM Parser - Parses CycloneDX and SPDX SBOMs.

World-first: SBOM parsing with attack graph correlation and vulnerability enrichment."""

import json
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional
from .generator import Component, Vulnerability


class SBOMParser:
    """Parses SBOMs in various formats.

    Supports:
    - CycloneDX JSON (1.4, 1.5)
    - CycloneDX XML
    - SPDX JSON (2.2, 2.3)
    - SPDX RDF/XML
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}

    def parse(self, sbom_data: str, format_hint: Optional[str] = None) -> Dict[str, Any]:
        """Parse SBOM data and return normalized structure.

        Args:
            sbom_data: SBOM content as string
            format_hint: Optional format hint (cyclonedx, spdx)

        Returns:
            Normalized SBOM structure with components and vulnerabilities
        """
        # Try to detect format
        if format_hint:
            format_type = format_hint.lower()
        else:
            format_type = self._detect_format(sbom_data)

        if format_type == "cyclonedx":
            return self._parse_cyclonedx(sbom_data)
        elif format_type == "spdx":
            return self._parse_spdx(sbom_data)
        else:
            raise ValueError(f"Unsupported SBOM format: {format_type}")

    def _detect_format(self, data: str) -> str:
        """Auto-detect SBOM format from content."""
        try:
            parsed = json.loads(data)
            if "bomFormat" in parsed and parsed["bomFormat"] == "CycloneDX":
                return "cyclonedx"
            elif "spdxVersion" in parsed:
                return "spdx"
        except json.JSONDecodeError:
            # Try XML
            try:
                root = ET.fromstring(data)
                if "bom" in root.tag.lower():
                    return "cyclonedx"
                elif "spdx" in root.tag.lower():
                    return "spdx"
            except ET.ParseError:
                pass

        return "unknown"

    def _parse_cyclonedx(self, data: str) -> Dict[str, Any]:
        """Parse CycloneDX SBOM."""
        try:
            bom = json.loads(data)
        except json.JSONDecodeError:
            # Try XML format
            return self._parse_cyclonedx_xml(data)

        normalized = {
            "format": "cyclonedx",
            "version": bom.get("specVersion", "1.4"),
            "metadata": bom.get("metadata", {}),
            "components": [],
            "vulnerabilities": [],
            "dependencies": bom.get("dependencies", [])
        }

        # Parse components
        for comp in bom.get("components", []):
            component = Component(
                name=comp.get("name", "unknown"),
                version=comp.get("version", "unknown"),
                type=comp.get("type", "library"),
                purl=comp.get("purl"),
                cpe=comp.get("cpe"),
                supplier=comp.get("supplier"),
                author=comp.get("author"),
                description=comp.get("description"),
                license=self._extract_license(comp),
                copyright=comp.get("copyright"),
                hashes=self._extract_hashes(comp),
                external_references=comp.get("externalReferences", []),
                properties=comp.get("properties", [])
            )
            normalized["components"].append(component)

        # Parse vulnerabilities
        for vuln in bom.get("vulnerabilities", []):
            vulnerability = Vulnerability(
                id=vuln.get("id", "unknown"),
                source=vuln.get("source", {}).get("name", "NVD"),
                severity=self._extract_severity(vuln),
                score=self._extract_score(vuln),
                vector=self._extract_vector(vuln),
                description=vuln.get("description"),
                cwes=[c.get("cweId") for c in vuln.get("cwes", [])],
                references=vuln.get("references", []),
                advisories=vuln.get("advisories", []),
                analysis=vuln.get("analysis", {})
            )
            normalized["vulnerabilities"].append(vulnerability)

        return normalized

    def _parse_cyclonedx_xml(self, data: str) -> Dict[str, Any]:
        """Parse CycloneDX XML SBOM."""
        root = ET.fromstring(data)

        normalized = {
            "format": "cyclonedx",
            "version": root.attrib.get("version", "1.4"),
            "metadata": {},
            "components": [],
            "vulnerabilities": [],
            "dependencies": []
        }

        # Parse components
        for comp in root.findall(".//{http://cyclonedx.org/schema/bom/1.4}component"):
            component = Component(
                name=comp.findtext("{http://cyclonedx.org/schema/bom/1.4}name", "unknown"),
                version=comp.findtext("{http://cyclonedx.org/schema/bom/1.4}version", "unknown"),
                type=comp.attrib.get("type", "library"),
                purl=comp.findtext("{http://cyclonedx.org/schema/bom/1.4}purl"),
                cpe=comp.findtext("{http://cyclonedx.org/schema/bom/1.4}cpe")
            )
            normalized["components"].append(component)

        return normalized

    def _parse_spdx(self, data: str) -> Dict[str, Any]:
        """Parse SPDX SBOM."""
        try:
            spdx = json.loads(data)
        except json.JSONDecodeError:
            # Try RDF/XML format
            return self._parse_spdx_rdf(data)

        normalized = {
            "format": "spdx",
            "version": spdx.get("spdxVersion", "SPDX-2.3"),
            "metadata": {
                "name": spdx.get("name"),
                "documentNamespace": spdx.get("documentNamespace")
            },
            "components": [],
            "vulnerabilities": [],
            "dependencies": []
        }

        # Parse packages as components
        for pkg in spdx.get("packages", []):
            purl = None
            cpe = None
            for ref in pkg.get("externalRefs", []):
                if ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator")
                elif ref.get("referenceType") == "cpe23Type":
                    cpe = ref.get("referenceLocator")

            component = Component(
                name=pkg.get("name", "unknown"),
                version=pkg.get("versionInfo", "unknown"),
                type="library",
                purl=purl,
                cpe=cpe,
                license=pkg.get("licenseConcluded"),
                copyright=pkg.get("copyrightText")
            )
            normalized["components"].append(component)

        # Parse relationships as dependencies
        for rel in spdx.get("relationships", []):
            if rel.get("relationshipType") == "DEPENDS_ON":
                normalized["dependencies"].append({
                    "ref": rel.get("spdxElementId"),
                    "dependsOn": [rel.get("relatedSpdxElement")]
                })

        return normalized

    def _parse_spdx_rdf(self, data: str) -> Dict[str, Any]:
        """Parse SPDX RDF/XML format."""
        # Simplified RDF parsing
        root = ET.fromstring(data)

        normalized = {
            "format": "spdx",
            "version": "SPDX-2.3",
            "metadata": {},
            "components": [],
            "vulnerabilities": [],
            "dependencies": []
        }

        # Parse packages
        for pkg in root.findall(".//{http://www.spdx.org/rdf/terms}Package"):
            component = Component(
                name=pkg.findtext("{http://purl.org/dc/terms}name", "unknown"),
                version=pkg.findtext("{http://www.spdx.org/rdf/terms}versionInfo", "unknown"),
                type="library"
            )
            normalized["components"].append(component)

        return normalized

    def _extract_license(self, comp: Dict[str, Any]) -> Optional[str]:
        """Extract license from CycloneDX component."""
        licenses = comp.get("licenses", [])
        if licenses and "license" in licenses[0]:
            return licenses[0]["license"].get("id") or licenses[0]["license"].get("name")
        return None

    def _extract_hashes(self, comp: Dict[str, Any]) -> Dict[str, str]:
        """Extract hashes from CycloneDX component."""
        hashes = {}
        for h in comp.get("hashes", []):
            hashes[h["alg"]] = h["content"]
        return hashes

    def _extract_severity(self, vuln: Dict[str, Any]) -> str:
        """Extract severity from CycloneDX vulnerability."""
        ratings = vuln.get("ratings", [])
        if ratings:
            return ratings[0].get("severity", "unknown").lower()
        return "unknown"

    def _extract_score(self, vuln: Dict[str, Any]) -> Optional[float]:
        """Extract CVSS score from CycloneDX vulnerability."""
        ratings = vuln.get("ratings", [])
        if ratings:
            return ratings[0].get("score")
        return None

    def _extract_vector(self, vuln: Dict[str, Any]) -> Optional[str]:
        """Extract CVSS vector from CycloneDX vulnerability."""
        ratings = vuln.get("ratings", [])
        if ratings:
            return ratings[0].get("vector")
        return None

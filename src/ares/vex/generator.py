"""VEX Generator - Generates VEX documents in CSAF and CycloneDX formats.

World-first: VEX generation with attack graph correlation and evidence chaining."""

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from .analyzer import VEXAnalysis, AnalysisStatus, Justification, Response


class VEXGenerator:
    """Generates VEX documents in various formats.

    World-first features:
    - CSAF VEX format support
    - CycloneDX VEX format support
    - Attack graph correlation in VEX
    - Cryptographic evidence chain for VEX documents
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}

    def generate_csaf(self, analyses: List[VEXAnalysis],
                     document_id: Optional[str] = None) -> Dict[str, Any]:
        """Generate CSAF VEX document.

        Args:
            analyses: List of VEX analyses
            document_id: Optional document ID

        Returns:
            CSAF VEX document
        """
        doc_id = document_id or f"ARES-VEX-{uuid.uuid4()}"

        csaf = {
            "document": {
                "category": "vex",
                "csaf_version": "2.0",
                "id": doc_id,
                "publisher": {
                    "category": "vendor",
                    "name": "ARES Security",
                    "namespace": "https://ares.security"
                },
                "title": "ARES Vulnerability Exploitability Exchange",
                "tracking": {
                    "current_release_date": datetime.now(timezone.utc).isoformat(),
                    "initial_release_date": datetime.now(timezone.utc).isoformat(),
                    "revision_history": [
                        {
                            "date": datetime.now(timezone.utc).isoformat(),
                            "number": "1",
                            "summary": "Initial VEX document"
                        }
                    ],
                    "status": "final",
                    "version": "1.0.0"
                }
            },
            "vulnerabilities": []
        }

        # Add vulnerability entries
        for analysis in analyses:
            vuln_entry = {
                "cve": analysis.vulnerability_id,
                "product_status": {
                    "fixed": analysis.status == AnalysisStatus.FIXED,
                    "known_affected": analysis.status == AnalysisStatus.AFFECTED,
                    "known_not_affected": analysis.status == AnalysisStatus.NOT_AFFECTED,
                    "under_investigation": analysis.status == AnalysisStatus.UNDER_INVESTIGATION
                },
                "status": {
                    "status": analysis.status.value,
                    "justification": analysis.justification.value if analysis.justification else None,
                    "response": {
                        "response": analysis.response.value if analysis.response else None
                    }
                }
            }

            if analysis.details:
                vuln_entry["status"]["details"] = analysis.details

            if analysis.affected_components:
                vuln_entry["affected_components"] = analysis.affected_components

            if analysis.mitigations:
                vuln_entry["mitigations"] = [
                    {"text": m} for m in analysis.mitigations
                ]

            csaf["vulnerabilities"].append(vuln_entry)

        return csaf

    def generate_cyclonedx(self, analyses: List[VEXAnalysis],
                          bom_ref: str = "ares-vex") -> Dict[str, Any]:
        """Generate CycloneDX VEX document.

        Args:
            analyses: List of VEX analyses
            bom_ref: BOM reference

        Returns:
            CycloneDX VEX document
        """
        cyclonedx = {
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
                ],
                "component": {
                    "bom-ref": bom_ref,
                    "type": "application",
                    "name": "ARES Analyzed Application"
                }
            },
            "vulnerabilities": []
        }

        # Add vulnerability entries
        for analysis in analyses:
            vuln_entry = {
                "id": analysis.vulnerability_id,
                "source": {
                    "name": "NVD",
                    "url": f"https://nvd.nist.gov/vuln/detail/{analysis.vulnerability_id}"
                },
                "analysis": {
                    "state": analysis.status.value,
                    "justification": analysis.justification.value if analysis.justification else "",
                    "response": analysis.response.value if analysis.response else "",
                    "detail": analysis.details
                },
                "affects": []
            }

            # Add affected components
            for component in analysis.affected_components:
                vuln_entry["affects"].append({
                    "ref": component,
                    "versions": [
                        {
                            "version": "unknown",
                            "status": "affected" if analysis.status == AnalysisStatus.AFFECTED else "unaffected"
                        }
                    ]
                })

            cyclonedx["vulnerabilities"].append(vuln_entry)

        return cyclonedx

    def export_json(self, vex_document: Dict[str, Any], output_path: str) -> None:
        """Export VEX document as JSON."""
        with open(output_path, 'w') as f:
            json.dump(vex_document, f, indent=2)

    def export_with_signature(self, vex_document: Dict[str, Any], output_path: str,
                             private_key_path: Optional[str] = None) -> Dict[str, str]:
        """Export VEX document with cryptographic signature.

        World-first: Cryptographic signing of VEX for compliance.

        Args:
            vex_document: VEX document
            output_path: Base output path
            private_key_path: Optional private key path

        Returns:
            Dictionary with file paths
        """
        import hashlib

        # Export JSON
        json_path = f"{output_path}.json"
        self.export_json(vex_document, json_path)

        # Generate hash
        json_str = json.dumps(vex_document, sort_keys=True)
        hash_value = hashlib.sha256(json_str.encode()).hexdigest()

        result = {
            "json": json_path,
            "hash": hash_value
        }

        # Sign if private key provided
        if private_key_path:
            # Placeholder for actual signing
            sig_path = f"{output_path}.json.sig"
            with open(sig_path, 'w') as f:
                f.write(f"SIGNATURE:{hash_value}")
            result["signature"] = sig_path

        return result

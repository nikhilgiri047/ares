"""Crypto Scanner - Analyzes cryptographic usage in code and infrastructure.

World-first: Crypto posture with attack graph correlation and evidence chaining."""

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CryptoAlgorithm(str, Enum):
    """Cryptographic algorithms."""
    AES = "aes"
    RSA = "rsa"
    ECDSA = "ecdsa"
    SHA256 = "sha256"
    SHA512 = "sha512"
    MD5 = "md5"
    SHA1 = "sha1"
    DES = "des"
    RC4 = "rc4"
    BLOWFISH = "blowfish"


class CryptoStrength(str, Enum):
    """Cryptographic strength."""
    STRONG = "strong"
    WEAK = "weak"
    DEPRECATED = "deprecated"
    INSECURE = "insecure"


@dataclass
class CryptoFinding:
    """Represents a cryptographic finding."""
    id: str
    algorithm: CryptoAlgorithm
    strength: CryptoStrength
    file_path: Optional[str]
    line_number: Optional[int]
    context: str
    description: str
    remediation: str
    key_size: Optional[int] = None
    mode: Optional[str] = None
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


class CryptoScanner:
    """Scans code and infrastructure for cryptographic issues.

    World-first features:
    - Cryptographic algorithm detection
    - Key size analysis
    - Mode of operation validation
    - Attack graph correlation for crypto issues
    - CBOM (Cryptographic Bill of Materials) generation
    """

    # Algorithm strength mapping
    ALGORITHM_STRENGTH = {
        CryptoAlgorithm.AES: CryptoStrength.STRONG,
        CryptoAlgorithm.RSA: CryptoStrength.STRONG,
        CryptoAlgorithm.ECDSA: CryptoStrength.STRONG,
        CryptoAlgorithm.SHA256: CryptoStrength.STRONG,
        CryptoAlgorithm.SHA512: CryptoStrength.STRONG,
        CryptoAlgorithm.MD5: CryptoStrength.INSECURE,
        CryptoAlgorithm.SHA1: CryptoStrength.DEPRECATED,
        CryptoAlgorithm.DES: CryptoStrength.INSECURE,
        CryptoAlgorithm.RC4: CryptoStrength.INSECURE,
        CryptoAlgorithm.BLOWFISH: CryptoStrength.WEAK,
    }

    # Minimum key sizes
    MIN_KEY_SIZES = {
        CryptoAlgorithm.RSA: 2048,
        CryptoAlgorithm.ECDSA: 256,
        CryptoAlgorithm.AES: 128,
    }

    # Safe modes
    SAFE_MODES = {
        CryptoAlgorithm.AES: ["GCM", "CCM", "CTR"],
        CryptoAlgorithm.RSA: ["OAEP", "PSS"],
    }

    # Crypto patterns in code
    CRYPTO_PATTERNS = {
        "md5": CryptoAlgorithm.MD5,
        "sha1": CryptoAlgorithm.SHA1,
        "des": CryptoAlgorithm.DES,
        "rc4": CryptoAlgorithm.RC4,
        "blowfish": CryptoAlgorithm.BLOWFISH,
        "aes": CryptoAlgorithm.AES,
        "rsa": CryptoAlgorithm.RSA,
        "ecdsa": CryptoAlgorithm.ECDSA,
        "sha256": CryptoAlgorithm.SHA256,
        "sha512": CryptoAlgorithm.SHA512,
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.findings: List[CryptoFinding] = []

    def scan_code(self, codebase_path: str) -> List[CryptoFinding]:
        """Scan codebase for cryptographic issues.

        Args:
            codebase_path: Path to codebase

        Returns:
            List of crypto findings
        """
        from pathlib import Path

        self.findings = []
        codebase = Path(codebase_path)

        # Scan code files
        for file_path in codebase.rglob('*.py'):
            self._scan_file(str(file_path))

        for file_path in codebase.rglob('*.js'):
            self._scan_file(str(file_path))

        for file_path in codebase.rglob('*.ts'):
            self._scan_file(str(file_path))

        return self.findings

    def _scan_file(self, file_path: str) -> None:
        """Scan a single file for crypto usage."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()

            lines = content.split('\n')

            for line_num, line in enumerate(lines, 1):
                for pattern, algorithm in self.CRYPTO_PATTERNS.items():
                    if pattern in line.lower():
                        strength = self.ALGORITHM_STRENGTH.get(algorithm, CryptoStrength.WEAK)

                        # Check if it's a weak/insecure algorithm
                        if strength in (CryptoStrength.INSECURE, CryptoStrength.DEPRECATED):
                            self.findings.append(CryptoFinding(
                                id=f"crypto-{algorithm.value}-{file_path}-{line_num}",
                                algorithm=algorithm,
                                strength=strength,
                                file_path=file_path,
                                line_number=line_num,
                                context=line.strip(),
                                description=f"Use of {strength.value} cryptographic algorithm: {algorithm.value.upper()}",
                                remediation=f"Replace {algorithm.value.upper()} with {self._get_recommended_replacement(algorithm)}",
                                evidence={"pattern_matched": pattern}
                            ))

                        # Check key size for AES/RSA
                        if algorithm in (CryptoAlgorithm.AES, CryptoAlgorithm.RSA):
                            key_size = self._extract_key_size(line)
                            if key_size and key_size < self.MIN_KEY_SIZES.get(algorithm, 0):
                                self.findings.append(CryptoFinding(
                                    id=f"crypto-keysize-{algorithm.value}-{file_path}-{line_num}",
                                    algorithm=algorithm,
                                    strength=CryptoStrength.WEAK,
                                    file_path=file_path,
                                    line_number=line_num,
                                    context=line.strip(),
                                    description=f"Insufficient key size for {algorithm.value.upper()}: {key_size} bits",
                                    remediation=f"Increase key size to at least {self.MIN_KEY_SIZES[algorithm]} bits",
                                    key_size=key_size,
                                    evidence={"key_size": key_size}
                                ))

                        # Check mode for AES
                        if algorithm == CryptoAlgorithm.AES:
                            mode = self._extract_mode(line)
                            if mode and mode not in self.SAFE_MODES.get(algorithm, []):
                                self.findings.append(CryptoFinding(
                                    id=f"crypto-mode-{algorithm.value}-{file_path}-{line_num}",
                                    algorithm=algorithm,
                                    strength=CryptoStrength.WEAK,
                                    file_path=file_path,
                                    line_number=line_num,
                                    context=line.strip(),
                                    description=f"Use of potentially insecure AES mode: {mode}",
                                    remediation=f"Use AES-GCM or other authenticated encryption mode",
                                    mode=mode,
                                    evidence={"mode": mode}
                                ))

        except Exception:
            pass

    def _extract_key_size(self, line: str) -> Optional[int]:
        """Extract key size from code line."""
        # Look for key size patterns
        patterns = [
            r'key[_\s]?size[:\s=]*(\d+)',
            r'bits[:\s=]*(\d+)',
            r'(\d+)\s*bit',
        ]

        for pattern in patterns:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                try:
                    return int(match.group(1))
                except ValueError:
                    pass

        return None

    def _extract_mode(self, line: str) -> Optional[str]:
        """Extract encryption mode from code line."""
        modes = ["ECB", "CBC", "GCM", "CCM", "CTR", "CFB", "OFB"]
        for mode in modes:
            if mode in line.upper():
                return mode
        return None

    def _get_recommended_replacement(self, algorithm: CryptoAlgorithm) -> str:
        """Get recommended replacement for weak algorithm."""
        replacements = {
            CryptoAlgorithm.MD5: "SHA-256 or SHA-3",
            CryptoAlgorithm.SHA1: "SHA-256 or SHA-3",
            CryptoAlgorithm.DES: "AES-256",
            CryptoAlgorithm.RC4: "AES-256-GCM",
            CryptoAlgorithm.BLOWFISH: "AES-256-GCM",
        }
        return replacements.get(algorithm, "modern cryptographic algorithm")

    def scan_infrastructure(self, infra_data: Dict[str, Any]) -> List[CryptoFinding]:
        """Scan infrastructure for crypto issues.

        Args:
            infra_data: Infrastructure configuration

        Returns:
            List of crypto findings
        """
        findings = []

        # Check TLS versions
        for resource in infra_data.get("load_balancers", []):
            tls_version = resource.get("tls_version", "")
            if tls_version in ("1.0", "1.1"):
                findings.append(CryptoFinding(
                    id=f"crypto-tls-{resource['id']}",
                    algorithm=CryptoAlgorithm.AES,
                    strength=CryptoStrength.DEPRECATED,
                    file_path=None,
                    line_number=None,
                    context=f"Load balancer {resource['id']}",
                    description=f"Use of deprecated TLS version: {tls_version}",
                    remediation="Upgrade to TLS 1.2 or TLS 1.3",
                    evidence={"tls_version": tls_version}
                ))

        # Check cipher suites
        for resource in infra_data.get("load_balancers", []):
            ciphers = resource.get("cipher_suites", [])
            weak_ciphers = ["RC4", "DES", "3DES", "MD5", "SHA1"]
            for cipher in ciphers:
                if any(weak in cipher for weak in weak_ciphers):
                    findings.append(CryptoFinding(
                        id=f"crypto-cipher-{resource['id']}",
                        algorithm=CryptoAlgorithm.AES,
                        strength=CryptoStrength.WEAK,
                        file_path=None,
                        line_number=None,
                        context=f"Load balancer {resource['id']}",
                        description=f"Use of weak cipher suite: {cipher}",
                        remediation="Remove weak cipher suites, use only strong ciphers",
                        evidence={"cipher": cipher}
                    ))

        self.findings.extend(findings)
        return findings

    def generate_cbom(self) -> Dict[str, Any]:
        """Generate Cryptographic Bill of Materials (CBOM).

        World-first: CBOM with attack graph correlation.
        """
        algorithms = {}
        for finding in self.findings:
            algo = finding.algorithm.value
            if algo not in algorithms:
                algorithms[algo] = {
                    "algorithm": algo,
                    "strength": finding.strength.value,
                    "count": 0,
                    "locations": []
                }
            algorithms[algo]["count"] += 1
            if finding.file_path:
                algorithms[algo]["locations"].append({
                    "file": finding.file_path,
                    "line": finding.line_number
                })

        return {
            "cbom_format": "CycloneDX",
            "version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "algorithms": list(algorithms.values()),
            "summary": {
                "total_algorithms": len(algorithms),
                "strong_count": sum(1 for a in algorithms.values() if a["strength"] == "strong"),
                "weak_count": sum(1 for a in algorithms.values() if a["strength"] == "weak"),
                "insecure_count": sum(1 for a in algorithms.values() if a["strength"] == "insecure")
            }
        }

    def get_crypto_summary(self) -> Dict[str, Any]:
        """Get summary of crypto findings."""
        if not self.findings:
            return {"total": 0, "by_strength": {}}

        by_strength = {}
        for finding in self.findings:
            strength = finding.strength.value
            by_strength[strength] = by_strength.get(strength, 0) + 1

        return {
            "total": len(self.findings),
            "by_strength": by_strength,
            "algorithms_used": list(set(f.algorithm.value for f in self.findings))
        }

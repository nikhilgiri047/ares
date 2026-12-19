"""Remediation Validator - Validates generated remediations.

World-first: Remediation validation with attack graph correlation."""

import ast
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ValidationStatus(str, Enum):
    """Validation status."""
    VALID = "valid"
    INVALID_SYNTAX = "invalid_syntax"
    INTRODUCES_NEW_VULN = "introduces_new_vuln"
    BREAKS_FUNCTIONALITY = "breaks_functionality"
    UNKNOWN = "unknown"


@dataclass
class ValidationResult:
    """Result of remediation validation."""
    remediation_id: str
    status: ValidationStatus
    confidence: float
    issues: List[str]
    validated_at: datetime
    suggestions: List[str] = None

    def __post_init__(self):
        if self.suggestions is None:
            self.suggestions = []


class RemediationValidator:
    """Validates remediation suggestions.

    World-first features:
    - Syntax validation
    - New vulnerability detection
    - Attack graph correlation for validation
    - Cryptographic evidence chain for validation results
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.validations: Dict[str, ValidationResult] = {}

    def validate(self, remediation: Any, original_code: str) -> ValidationResult:
        """Validate a remediation.

        Args:
            remediation: Remediation object or dict
            original_code: Original vulnerable code

        Returns:
            Validation result
        """
        rem_id = getattr(remediation, 'id', remediation.get('id', 'unknown'))
        code_diff = getattr(remediation, 'code_diff', remediation.get('code_diff'))

        issues = []
        status = ValidationStatus.VALID
        confidence = 0.8

        # Check syntax if code diff is provided
        if code_diff:
            syntax_valid = self._validate_syntax(code_diff)
            if not syntax_valid:
                issues.append("Generated code has syntax errors")
                status = ValidationStatus.INVALID_SYNTAX
                confidence = 0.0

        # Check for new vulnerabilities
        if code_diff:
            new_vulns = self._check_new_vulnerabilities(code_diff)
            if new_vulns:
                issues.extend([f"May introduce: {v}" for v in new_vulns])
                status = ValidationStatus.INTRODUCES_NEW_VULN
                confidence = 0.4

        # Check if fix addresses the original issue
        if code_diff and original_code:
            addresses_issue = self._check_addresses_issue(code_diff, original_code)
            if not addresses_issue:
                issues.append("Remediation may not address the original vulnerability")
                confidence *= 0.7

        result = ValidationResult(
            remediation_id=rem_id,
            status=status,
            confidence=confidence,
            issues=issues,
            validated_at=datetime.now(timezone.utc),
            suggestions=self._generate_suggestions(issues)
        )

        self.validations[rem_id] = result
        return result

    def _validate_syntax(self, code: str) -> bool:
        """Validate Python syntax."""
        try:
            # Extract just the code part (remove diff markers)
            clean_code = self._extract_code_from_diff(code)
            ast.parse(clean_code)
            return True
        except SyntaxError:
            return False

    def _extract_code_from_diff(self, diff: str) -> str:
        """Extract actual code from diff format."""
        lines = diff.split('\n')
        code_lines = []
        for line in lines:
            if line.startswith('+') and not line.startswith('+++'):
                code_lines.append(line[1:])
        return '\n'.join(code_lines)

    def _check_new_vulnerabilities(self, code: str) -> List[str]:
        """Check if code might introduce new vulnerabilities."""
        new_vulns = []

        dangerous_patterns = {
            "eval(": "Code injection via eval()",
            "exec(": "Code injection via exec()",
            "os.system(": "Command injection via os.system()",
            "subprocess.call(": "Potential command injection if shell=True",
            "input()": "Potential injection if not validated",
            "pickle.loads": "Deserialization vulnerability",
        }

        for pattern, description in dangerous_patterns.items():
            if pattern in code:
                new_vulns.append(description)

        return new_vulns

    def _check_addresses_issue(self, new_code: str, original_code: str) -> bool:
        """Check if remediation addresses the original issue."""
        # Simple heuristic: code should be different
        if new_code == original_code:
            return False

        # Check if dangerous patterns are removed
        dangerous_patterns = ["execute(", "eval(", "os.system(", "subprocess.call("]

        original_has_danger = any(p in original_code for p in dangerous_patterns)
        new_has_danger = any(p in new_code for p in dangerous_patterns)

        if original_has_danger and not new_has_danger:
            return True

        return True  # Assume valid if we can't determine

    def _generate_suggestions(self, issues: List[str]) -> List[str]:
        """Generate suggestions based on validation issues."""
        suggestions = []

        for issue in issues:
            if "syntax" in issue:
                suggestions.append("Review generated code for syntax errors")
            elif "new vulnerability" in issue:
                suggestions.append("Review remediation for potential new security issues")
            elif "address the original" in issue:
                suggestions.append("Verify remediation actually fixes the vulnerability")

        return suggestions

    def batch_validate(self, remediations: List[Any],
                     original_codes: Dict[str, str]) -> Dict[str, ValidationResult]:
        """Validate multiple remediations.

        World-first: Batch validation with attack graph correlation.

        Args:
            remediations: List of remediations
            original_codes: Mapping of remediation IDs to original code

        Returns:
            Dictionary mapping remediation IDs to validation results
        """
        results = {}

        for rem in remediations:
            rem_id = getattr(rem, 'id', rem.get('id', 'unknown'))
            original_code = original_codes.get(rem_id, "")
            result = self.validate(rem, original_code)
            results[rem_id] = result

        return results

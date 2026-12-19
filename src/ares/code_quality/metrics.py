"""Code Quality Metrics - Data structures for code quality measurements.

World-first: Code quality metrics with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class CodeSmellType(str, Enum):
    """Types of code smells."""
    LONG_METHOD = "long_method"
    LONG_PARAMETER_LIST = "long_parameter_list"
    DUPLICATE_CODE = "duplicate_code"
    LARGE_CLASS = "large_class"
    FEATURE_ENVY = "feature_envy"
    DATA_CLUMPS = "data_clumps"
    PRIMITIVE_OBSESSION = "primitive_obsession"
    SWITCH_STATEMENTS = "switch_statements"
    LAZY_CLASS = "lazy_class"
    COMPLEX_CONDITIONAL = "complex_conditional"
    DEAD_CODE = "dead_code"
    MAGIC_NUMBERS = "magic_numbers"
    GOD_CLASS = "god_class"
    SPAGHETTI_CODE = "spaghetti_code"


@dataclass
class CodeSmell:
    """Represents a code smell finding."""
    id: str
    type: CodeSmellType
    file_path: str
    line_number: int
    severity: str
    description: str
    remediation: str
    confidence: float
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class CodeDuplication:
    """Represents code duplication."""
    id: str
    file_path: str
    start_line: int
    end_line: int
    duplicated_in: List[str]  # List of (file_path, line_number)
    duplication_percentage: float
    lines_count: int
    severity: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class CyclomaticComplexity:
    """Represents cyclomatic complexity measurement."""
    file_path: str
    function_name: str
    line_number: int
    complexity: int
    severity: str
    decision_points: List[int]
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class TechnicalDebt:
    """Represents technical debt."""
    id: str
    category: str
    description: string
    file_path: str
    line_number: int
    estimated_hours: float
    priority: str
    interest_rate: float  # How much debt grows over time
    created_at: datetime
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = datetime.now(timezone.utc)
        if self.evidence is None:
            self.evidence = {}


@dataclass
class CodeCoverage:
    """Represents code coverage metrics."""
    file_path: str
    line_coverage: float  # Percentage
    branch_coverage: float  # Percentage
    function_coverage: float  # Percentage
    uncovered_lines: List[int]
    severity: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}


@dataclass
class MaintainabilityIndex:
    """Represents maintainability index."""
    file_path: str
    mi_score: float  # 0-100
    mi_rating: str  # A, B, C, D
    volume: float
    cyclomatic_complexity: float
    effort: float
    time: float  # Minutes to understand
    bugs: float  # Estimated bugs
    severity: str
    evidence: Dict[str, Any] = None

    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}

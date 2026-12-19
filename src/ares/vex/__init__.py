"""VEX (Vulnerability Exploitability Exchange) - Analyzes and documents vulnerability exploitability.

World-first: VEX with attack graph correlation and evidence chaining."""

from .analyzer import VEXAnalyzer
from .generator import VEXGenerator

__all__ = ["VEXAnalyzer", "VEXGenerator"]

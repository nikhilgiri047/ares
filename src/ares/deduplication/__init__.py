"""Deduplication Engine - Deduplicates findings across scanners.

World-first: Deduplication with attack graph correlation and evidence chaining."""

from .engine import DeduplicationEngine

__all__ = ["DeduplicationEngine"]

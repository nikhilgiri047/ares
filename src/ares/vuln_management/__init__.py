"""Vulnerability Management Platform - Product organization, lifecycle, workflows.

World-first: Vulnerability management with attack graph correlation and evidence chaining."""

from .platform import VulnManagementPlatform
from .product import Product
from .lifecycle import FindingLifecycle
from .workflow import WorkflowEngine

__all__ = ["VulnManagementPlatform", "Product", "FindingLifecycle", "WorkflowEngine"]

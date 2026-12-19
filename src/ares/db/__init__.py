"""Database module for ARES."""

from __future__ import annotations

from sqlalchemy import MetaData, Table, Column, Integer, String, Text, DateTime, JSON, Boolean, ForeignKey
from sqlalchemy.orm import registry, Mapped, mapped_column, relationship
from sqlalchemy.sql import func

mapper = registry()
metadata = MetaData()


async def create_all() -> None:
    """Create all tables - async version for database imports."""
    metadata.create_all()


# Scans table
scans_table = Table(
    "scans",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("target", String(255), nullable=False),
    Column("target_type", String(50), nullable=False),
    Column("status", String(20), default="pending"),
    Column("created_at", DateTime, server_default=func.now()),
    Column("completed_at", DateTime, nullable=True),
    Column("duration_seconds", Integer, nullable=True),
    Column("findings_count", Integer, default=0),
    Column("config", JSON, nullable=True),
)


# Findings table
findings_table = Table(
    "findings",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("scan_id", String(36), ForeignKey("scans.id"), nullable=False),
    Column("vulnerability_type", String(100), nullable=False),
    Column("severity", String(20), default="medium"),
    Column("confidence", String(20), default="medium"),
    Column("title", String(255), nullable=False),
    Column("description", Text, nullable=True),
    Column("recommendation", Text, nullable=True),
    Column("location", String(500), nullable=True),
    Column("line_number", Integer, nullable=True),
    Column("code_snippet", Text, nullable=True),
    Column("cvss_score", String(10), nullable=True),
    Column("cwe_id", String(20), nullable=True),
    Column("severity_rank", Integer, default=3),
    Column("root_cause_id", String(36), nullable=True),
    Column("remediation_id", String(36), nullable=True),
    Column("verification_status", String(20), default="pending"),
    Column("evidence", JSON, nullable=True),
    Column("created_at", DateTime, server_default=func.now()),
)


# Root causes table
root_causes_table = Table(
    "root_causes",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("finding_id", String(36), ForeignKey("findings.id"), nullable=False),
    Column("analysis", Text, nullable=False),
    Column("confidence", String(20), default="medium"),
    Column("evidence_chain", JSON, nullable=True),
    Column("created_at", DateTime, server_default=func.now()),
)


# Remediations table
remediations_table = Table(
    "remediations",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("finding_id", String(36), ForeignKey("findings.id"), nullable=False),
    Column("fix_type", String(50), nullable=False),
    Column("language", String(50), nullable=True),
    Column("file_path", String(500), nullable=True),
    Column("patch_content", Text, nullable=True),
    Column("explanation", Text, nullable=True),
    Column("ai_confidence", String(20), nullable=True),
    Column("created_at", DateTime, server_default=func.now()),
)


# Verify attempts table
verify_attempts_table = Table(
    "verify_attempts",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("remediation_id", String(36), ForeignKey("remediations.id"), nullable=False),
    Column("test_results", JSON, nullable=True),
    Column("status", String(20), default="pending"),
    Column("passed", Boolean, default=False),
    Column("evidence_hash", String(64), nullable=True),
    Column("created_at", DateTime, server_default=func.now()),
)


# Evidence chain table
evidence_table = Table(
    "evidence",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("scan_id", String(36), ForeignKey("scans.id"), nullable=False),
    Column("finding_id", String(36), ForeignKey("findings.id"), nullable=True),
    Column("evidence_type", String(50), nullable=False),
    Column("content", Text, nullable=False),
    Column("hash", String(64), nullable=True),
    Column("timestamp", DateTime, server_default=func.now()),
    Column("created_by", String(100), nullable=True),
)


# Threat models table
threat_models_table = Table(
    "threat_models",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("scan_id", String(36), ForeignKey("scans.id"), nullable=False),
    Column("attack_graph", JSON, nullable=False),
    Column("risk_score", String(20), nullable=True),
    Column("created_at", DateTime, server_default=func.now()),
)


# Persisted workspace state tables
# Audit logs table
audit_logs_table = Table(
    "audit_logs",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("action", String(100), nullable=False),
    Column("user", String(100), nullable=False),
    Column("timestamp", DateTime, default=func.now()),
    Column("ip_address", String(64), nullable=True),
    Column("detail", Text, nullable=True),
)


# Policies table
policies_table = Table(
    "policies",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("name", String(255), nullable=False),
    Column("type", String(64), nullable=False),
    Column("severity", String(20), nullable=False),
    Column("description", Text, nullable=True),
    Column("enabled", Boolean, default=True),
)


# SBOM components table
sboms_table = Table(
    "sboms",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("component_name", String(255), nullable=False),
    Column("version", String(100), nullable=True),
    Column("supplier", String(255), nullable=True),
    Column("licenses", JSON, nullable=True),
    Column("vulnerabilities", JSON, nullable=True),
    Column("purl", String(500), nullable=True),
)


# Threat model records table
threat_models_state_table = Table(
    "threat_model_records",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("scan_id", String(36), nullable=True),
    Column("architecture", String(64), nullable=False),
    Column("risk_score", String(20), nullable=True),
    Column("threats", JSON, nullable=True),
    Column("findings_analyzed", Integer, default=0),
    Column("created_at", DateTime, default=func.now()),
)


# Generated remediation records table
remediation_records_table = Table(
    "remediation_records",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("finding_id", String(36), nullable=False),
    Column("fix_type", String(50), nullable=False),
    Column("language", String(50), nullable=True),
    Column("location", String(500), nullable=True),
    Column("patch_content", Text, nullable=True),
    Column("explanation", Text, nullable=True),
    Column("ai_confidence", String(20), nullable=True),
    Column("created_at", DateTime, default=func.now()),
)


# User sessions table
sessions_table = Table(
    "sessions",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("token_hash", String(128), nullable=False, unique=True),
    Column("created_at", DateTime, server_default=func.now()),
    Column("expires_at", DateTime, nullable=False),
    Column("is_valid", Boolean, default=True),
)
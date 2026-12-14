"""ARES Database Models - SQLAlchemy ORM."""

from datetime import datetime
from enum import Enum
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Column,
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    JSON,
    Integer,
    String,
    Table,
    Text,
    func,
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship

Base = declarative_base()


class ScanStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, Enum):
    DAST = "dast"
    SAST = "sast"
    DEPENDENCY = "dependency"
    CONTAINER = "container"
    KUBERNETES = "kubernetes"
    IAC = "iac"
    MALWARE = "malware"
    SECRET = "secret"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    CSRF = "csrf"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    VULNERABLE_COMPONENT = "vulnerable_component"
    INSECURE_AUTHENTICATION = "insecure_authentication"
    INSECURE_AUTHORIZATION = "insecure_authorization"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    RCE = "remote_code_execution"
    SSRF = "ssrf"
    IDOR = "idor"
    LOG_FORGING = "log_forging"
    INSECURE_CRYPTO = "insecure_crypto"
    OPEN_REDIRECT = "open_redirect"
    LDAP_INJECTION = "ldap_injection"


class FindingStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    WONT_FIX = "wont_fix"


# Association table for scan-finding relationship
scan_findings = Table(
    "scan_findings",
    Base.metadata,
    Column("scan_id", String(36), ForeignKey("scans.id"), primary_key=True),
    Column("finding_id", String(36), ForeignKey("findings.id"), primary_key=True),
)


class Session(Base):
    """User session table for authentication."""
    __tablename__ = "sessions"

    id = Column(String(36), primary_key=True)
    user_id = Column(String(36), nullable=True)
    token_hash = Column(String(128), nullable=False)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Integer, default=1)


class Scan(Base):
    """Scan results table."""
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    scan_type = Column(SAEnum(ScanType), nullable=False)
    target = Column(String(2048), nullable=False)
    target_type = Column(String(50), nullable=True)

    status = Column(SAEnum(ScanStatus), default=ScanStatus.PENDING)
    progress = Column(Integer, default=0)

    profile = Column(String(100), nullable=True)
    config = Column(JSON, default=dict)
    exclusions = Column(JSON, default=list)

    created_at = Column(DateTime, default=datetime.utcnow)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    duration_seconds = Column(Float, nullable=True)

    findings_count = Column(Integer, default=0)
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)

    scanner_version = Column(String(50), nullable=True)
    engine_version = Column(String(50), nullable=True)
    raw_results = Column(JSON, nullable=True)

    findings = relationship(
        "Finding",
        secondary=scan_findings,
        back_populates="scans"
    )
    remediations = relationship("Remediation", back_populates="scan")
    verifications = relationship("Verification", back_populates="scan")
    evidence_chain = relationship("Evidence", back_populates="scan")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "scan_type": self.scan_type.value if self.scan_type else None,
            "target": self.target,
            "status": self.status.value if self.status else None,
            "progress": self.progress,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "duration_seconds": self.duration_seconds,
            "findings_count": self.findings_count,
        }


class Finding(Base):
    """Security findings table."""
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)

    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    finding_type = Column(SAEnum(FindingType), nullable=False)
    severity = Column(SAEnum(Severity), nullable=False)

    file_path = Column(String(2048), nullable=True)
    line_start = Column(Integer, nullable=True)
    line_end = Column(Integer, nullable=True)
    code_snippet = Column(Text, nullable=True)

    evidence = Column(JSON, default=dict)
    cvss_score = Column(Float, nullable=True)
    cwe_id = Column(String(20), nullable=True)

    author = Column(String(255), nullable=True)
    commit = Column(String(40), nullable=True)
    branch = Column(String(255), nullable=True)

    status = Column(SAEnum(FindingStatus), default=FindingStatus.OPEN)
    priority_score = Column(Integer, nullable=True)

    root_cause = Column(Text, nullable=True)
    confidence_score = Column(Float, nullable=True)
    attack_vector = Column(JSON, default=dict)

    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    remediation_id = Column(String(36), ForeignKey("remediations.id"), nullable=True)

    scans = relationship(
        "Scan",
        secondary=scan_findings,
        back_populates="findings"
    )
    remediation = relationship("Remediation", back_populates="finding")
    evidence_items = relationship("Evidence", back_populates="finding")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "title": self.title,
            "description": self.description,
            "finding_type": self.finding_type.value if self.finding_type else None,
            "severity": self.severity.value if self.severity else None,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "cwe_id": self.cwe_id,
            "status": self.status.value if self.status else None,
            "cvss_score": self.cvss_score,
            "priority_score": self.priority_score,
            "confidence_score": self.confidence_score,
            "created_at": self.first_seen.isoformat() if self.first_seen else None,
            "remediation_id": self.remediation_id,
        }


class RootCause(Base):
    """Root cause analysis results."""
    __tablename__ = "root_causes"

    id = Column(String(36), primary_key=True)
    finding_id = Column(String(36), ForeignKey("findings.id"), nullable=False)
    analysis_type = Column(String(50), nullable=False)

    description = Column(Text, nullable=False)
    code_locations = Column(JSON, default=list)

    contributing_factors = Column(JSON, default=dict)
    recommendations = Column(JSON, default=list)

    confidence = Column(Float, nullable=True)
    evidence_hash = Column(String(64), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Remediation(Base):
    """Remediation steps and generated fixes."""
    __tablename__ = "remediations"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    finding_id = Column(String(36), ForeignKey("findings.id"), nullable=True)

    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    fix_type = Column(String(50), nullable=True)

    ai_model = Column(String(100), nullable=True)
    ai_prompt = Column(Text, nullable=True)
    ai_response = Column(JSON, default=dict)
    confidence_score = Column(Float, nullable=True)

    patch_diff = Column(Text, nullable=True)
    patch_file = Column(String(1024), nullable=True)

    before_code = Column(Text, nullable=True)
    after_code = Column(Text, nullable=True)

    status = Column(String(50), default="pending")
    applied_at = Column(DateTime, nullable=True)

    risk_score = Column(Float, nullable=True)
    breaking_change = Column(Integer, default=0)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    scan = relationship("Scan", back_populates="remediations")
    finding = relationship("Finding", back_populates="remediation")
    verification_attempts = relationship("Verification", back_populates="remediation")
    evidence_chain = relationship("Evidence", back_populates="remediation")


class Verification(Base):
    """Verification results after remediation."""
    __tablename__ = "verifications"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    remediation_id = Column(String(36), ForeignKey("remediations.id"), nullable=True)
    finding_id = Column(String(36), ForeignKey("findings.id"), nullable=True)

    method = Column(String(50), nullable=False)
    test_type = Column(String(50), nullable=True)

    passed = Column(Integer, default=0)
    test_output = Column(Text, nullable=True)
    test_duration_seconds = Column(Float, nullable=True)

    impacted_tests = Column(JSON, default=list)
    risk_reduction = Column(Float, nullable=True)

    status = Column(String(50), default="pending")

    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    scan = relationship("Scan", back_populates="verifications")
    remediation = relationship("Remediation", back_populates="verification_attempts")


class Evidence(Base):
    """Immutable evidence chain for audit/compliance."""
    __tablename__ = "evidence"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    finding_id = Column(String(36), ForeignKey("findings.id"), nullable=True)
    remediation_id = Column(String(36), ForeignKey("remediations.id"), nullable=True)

    evidence_type = Column(String(50), nullable=False)

    title = Column(String(255), nullable=False)
    content = Column(Text, nullable=False)
    content_hash = Column(String(64), nullable=False)

    source_url = Column(String(2048), nullable=True)
    source_type = Column(String(50), nullable=True)
    source_metadata = Column(JSON, default=dict)

    previous_hash = Column(String(64), nullable=True)
    merkle_root = Column(String(64), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    verified_at = Column(DateTime, nullable=True)

    scan = relationship("Scan", back_populates="evidence_chain")
    finding = relationship("Finding", back_populates="evidence_items")
    remediation = relationship("Remediation", back_populates="evidence_chain")


class ThreatModel(Base):
    """Threat modeling data."""
    __tablename__ = "threat_models"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    name = Column(String(255), nullable=False)

    attack_graph = Column(JSON, default=dict)
    attack_vectors = Column(JSON, default=list)
    threat_landscape = Column(JSON, default=dict)

    risk_score = Column(Float, nullable=True)
    attack_surface = Column(JSON, default=dict)

    mitigations = Column(JSON, default=list)
    security_controls = Column(JSON, default=list)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ComplianceReport(Base):
    """Compliance reporting data."""
    __tablename__ = "compliance_reports"

    id = Column(String(36), primary_key=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)

    standards = Column(JSON, default=dict)

    compliance_score = Column(Float, nullable=True)
    total_rules = Column(Integer, default=0)
    compliant_rules = Column(Integer, default=0)

    report_html = Column(Text, nullable=True)
    report_pdf_path = Column(String(1024), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    generated_at = Column(DateTime, nullable=True)
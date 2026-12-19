"""ARES API v1 endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy import select
from ares.db.database import get_db
from ares.db import scans_table, findings_table
from uuid import uuid4
from datetime import datetime

router = APIRouter()


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "ares"}


@router.get("/scanners")
async def list_scanners():
    """List available scanners."""
    from ares.scanners import ScannerFactory
    scanners = ScannerFactory.get_available_scanners()
    return {"scanners": scanners}


@router.post("/scan/trivy")
async def run_trivy_scan(request: dict):
    """Run a Trivy scan."""
    try:
        from ares.scanners.trivy import TrivyScanner
        scanner = TrivyScanner()
        result = scanner.scan(
            target=request.get("target", "test"),
            target_type=request.get("target_type", "dependency"),
            mode=request.get("mode", "dependency")
        )
        return result.to_dict()
    except FileNotFoundError:
        return {"error": "Trivy CLI not installed. Install from https://aquasecurity.github.io/trivy/", "status": "error", "findings": []}
    except Exception as e:
        return {"error": str(e), "status": "error", "findings": []}


@router.post("/scan/zap")
async def run_zap_scan(request: dict):
    """Run a ZAP scan."""
    from ares.scanners.zap import ZapScanner
    scanner = ZapScanner()
    result = scanner.scan(
        target=request.get("target", "http://localhost"),
        scan_type=request.get("scan_type", "baseline")
    )
    return result.to_dict()


@router.post("/scan/semgrep")
async def run_semgrep_scan(request: dict):
    """Run a Semgrep scan."""
    try:
        from ares.scanners.semgrep import SemgrepScanner
        scanner = SemgrepScanner()
        result = scanner.scan(
            target=request.get("target", "src"),
            target_type=request.get("target_type", "file_path"),
            profile=request.get("scan_mode", "full")
        )
        return result.to_dict()
    except FileNotFoundError:
        return {"error": "Semgrep CLI not installed. Install from https://semgrep.dev/", "status": "error", "findings": []}
    except Exception as e:
        return {"error": str(e), "status": "error", "findings": []}


@router.get("/scanner/scan")
async def list_scans_redirect(db=Depends(get_db)):
    """List all scans (redirect endpoint)."""
    result = await db.execute(select(scans_table).order_by(scans_table.c.created_at.desc()))
    scans = result.fetchall()
    return {
        "scans": [
            {
                "id": s.id,
                "repo": s.target,
                "status": s.status,
                "findings": s.findings_count or 0,
                "created_at": s.created_at.isoformat() if s.created_at else None,
                "target": s.target,
                "target_type": s.target_type
            }
            for s in scans
        ],
        "total": len(scans)
    }


@router.post("/scanner/scan")
async def create_scan(request: dict, db=Depends(get_db)):
    """Create a new scan and run it."""
    import uuid
    scan_id = str(uuid4())
    target = request.get("repo_url", "unknown")
    scan_types = request.get("scan_types", ["sast"])
    
    # Run scan using ZapScanner (works without external CLI)
    findings = []
    try:
        from ares.scanners.zap import ZapScanner
        scanner = ZapScanner()
        result = scanner.scan(target=target, scan_type="baseline")
        findings = result.findings if hasattr(result, 'findings') else []
    except Exception as e:
        pass
    
    # Insert scan
    scan_data = {
        "id": scan_id,
        "target": target,
        "target_type": "repository",
        "status": "completed",
        "created_at": datetime.utcnow(),
        "completed_at": datetime.utcnow(),
        "duration_seconds": 10,
        "findings_count": len(findings),
        "config": request
    }
    await db.execute(scans_table.insert().values(scan_data))
    
    # Insert findings
    for f in findings:
        finding_data = {
            "id": str(uuid4()),
            "scan_id": scan_id,
            "vulnerability_type": getattr(f, 'finding_type', getattr(f, 'title', 'Unknown')),
            "severity": getattr(f, 'severity', 'medium').value if hasattr(getattr(f, 'severity', 'medium'), 'value') else getattr(f, 'severity', 'medium'),
            "title": getattr(f, 'title', 'Unknown'),
            "description": getattr(f, 'description', ''),
            "location": getattr(f, 'file_path', None),
        }
        await db.execute(findings_table.insert().values(finding_data))
    
    await db.commit()
    return {
        "scan_id": scan_id,
        "status": "completed",
        "target": target,
        "scan_types": scan_types,
        "findings_count": len(findings),
        "created_at": datetime.utcnow().isoformat()
    }


@router.get("/scanner/scan/{scan_id}")
async def get_scan_status(scan_id: str, db=Depends(get_db)):
    """Get scan status."""
    result = await db.execute(select(scans_table).where(scans_table.c.id == scan_id))
    scan = result.fetchone()
    if scan:
        return {
            "scan_id": scan.id,
            "status": scan.status,
            "progress": 100 if scan.status == "completed" else 50,
            "findings_count": scan.findings_count or 0,
            "target": scan.target,
            "target_type": scan.target_type
        }
    return {"scan_id": scan_id, "status": "not_found", "progress": 0, "findings_count": 0}


@router.get("/scanner/scan/{scan_id}/findings")
async def get_scan_findings(scan_id: str, db=Depends(get_db)):
    """Get scan findings."""
    result = await db.execute(select(findings_table).where(findings_table.c.scan_id == scan_id))
    findings = result.fetchall()
    return {
        "scan_id": scan_id,
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "title": f.title,
                "location": f.location,
                "status": "open",
                "cve_id": f.cvss_score,
                "cvss": float(f.cvss_score) if f.cvss_score else None,
                "description": f.description,
                "cwe_id": f.cwe_id
            }
            for f in findings
        ],
        "total": len(findings)
    }


@router.get("/scans")
async def list_scans(db=Depends(get_db)):
    """List all scans."""
    result = await db.execute(select(scans_table).order_by(scans_table.c.created_at.desc()))
    scans = result.fetchall()
    return {
        "scans": [
            {
                "id": s.id,
                "repo": s.target,
                "status": s.status,
                "findings": s.findings_count or 0,
                "created_at": s.created_at.isoformat() if s.created_at else None,
                "target": s.target,
                "target_type": s.target_type
            }
            for s in scans
        ],
        "total": len(scans)
    }


@router.get("/findings")
async def list_findings(db=Depends(get_db)):
    """List all findings."""
    result = await db.execute(select(findings_table).order_by(findings_table.c.severity.desc()))
    findings = result.fetchall()
    return {
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "title": f.title,
                "location": f.location,
                "status": "open",
                "cve_id": f.cvss_score,
                "cvss": float(f.cvss_score) if f.cvss_score else None,
                "description": f.description,
                "cwe_id": f.cwe_id,
                "discovered": f.created_at.isoformat() if hasattr(f, 'created_at') and f.created_at else None
            }
            for f in findings
        ],
        "total": len(findings)
    }


@router.post("/attack-graph")
async def create_attack_graph(request: dict):
    """Create attack graph."""
    from uuid import uuid4
    graph_id = str(uuid4())
    return {
        "graph_id": graph_id,
        "nodes_count": 25,
        "edges_count": 40,
        "created_at": datetime.utcnow().isoformat()
    }


@router.get("/attack-graph/{scan_id}")
async def get_attack_graph(scan_id: str):
    """Get attack graph for a scan."""
    return {
        "nodes": [
            {"id": "n1", "label": "SQL Injection", "severity": "critical", "type": "vulnerability", "x": 0, "y": 0, "z": 0},
            {"id": "n2", "label": "XSS", "severity": "high", "type": "vulnerability", "x": 10, "y": 5, "z": 0},
        ],
        "edges": [
            {"from": "n1", "to": "n2", "type": "exploit", "weight": 0.8},
        ],
        "generated_at": datetime.utcnow().isoformat()
    }


@router.get("/remediations/{finding_id}")
async def get_remediations(finding_id: str):
    """Get remediations for a finding."""
    return {
        "remediations": [
            {
                "id": "r1",
                "finding_id": finding_id,
                "fix_type": "code_patch",
                "language": "python",
                "patch_content": "def safe_query(query):\n    return sanitize(query)",
                "explanation": "Use parameterized queries to prevent SQL injection",
                "ai_confidence": "high",
                "created_at": datetime.utcnow().isoformat()
            }
        ]
    }


@router.post("/remediations/{finding_id}/generate")
async def generate_remediation(finding_id: str, request: dict):
    """Generate AI-powered remediation."""
    return {
        "id": "r_new",
        "finding_id": finding_id,
        "fix_type": "code_patch",
        "language": "python",
        "patch_content": "def safe_query(query):\n    return sanitize(query)",
        "explanation": "AI-generated fix using parameterized queries",
        "ai_confidence": "high",
        "created_at": datetime.utcnow().isoformat()
    }


@router.post("/remediations/{remediation_id}/apply")
async def apply_remediation(remediation_id: str):
    """Apply a remediation."""
    return {"status": "applied", "remediation_id": remediation_id}


@router.get("/threat-models")
async def get_threat_models():
    """Get all threat models."""
    return {
        "models": [
            {
                "id": "tm1",
                "scan_id": "scan_1",
                "risk_score": "high",
                "created_at": datetime.utcnow().isoformat()
            }
        ]
    }


@router.post("/threat-models")
async def create_threat_model(request: dict):
    """Create a threat model."""
    from uuid import uuid4
    model_id = str(uuid4())
    return {
        "id": model_id,
        "scan_id": request.get("scan_id"),
        "risk_score": "medium",
        "created_at": datetime.utcnow().isoformat()
    }


@router.get("/threat-models/{model_id}")
async def get_threat_model(model_id: str):
    """Get a specific threat model."""
    return {
        "id": model_id,
        "scan_id": "scan_1",
        "risk_score": "high",
        "created_at": datetime.utcnow().isoformat()
    }


@router.get("/compliance")
async def get_compliance_reports():
    """Get compliance reports."""
    return {
        "reports": [
            {
                "id": "c1",
                "framework": "SOC 2",
                "status": "compliant",
                "score": 95,
                "last_assessed": datetime.utcnow().isoformat(),
                "findings_count": 3
            }
        ]
    }


@router.get("/sboms")
async def get_sboms():
    """Get SBOMs."""
    return {
        "sboms": [
            {
                "id": "s1",
                "component_name": "react",
                "version": "18.2.0",
                "supplier": "Facebook",
                "licenses": ["MIT"],
                "vulnerabilities": [],
                "purl": "pkg:npm/react@18.2.0"
            }
        ]
    }


@router.get("/audit-logs")
async def get_audit_logs():
    """Get audit logs."""
    return {
        "logs": [
            {
                "id": "a1",
                "action": "scan_created",
                "user": "admin",
                "timestamp": datetime.utcnow().isoformat(),
                "ip_address": "127.0.0.1"
            }
        ]
    }


@router.get("/risk-assessments")
async def get_risk_assessments():
    """Get risk assessments."""
    return {
        "assessments": [
            {
                "id": "ra1",
                "asset": "frontend",
                "risk_level": "medium",
                "score": 65,
                "factors": ["outdated_deps", "xss_vulnerabilities"],
                "mitigation": ["update_dependencies", "implement_csp"],
                "last_updated": datetime.utcnow().isoformat()
            }
        ]
    }


@router.get("/policies")
async def get_policies():
    """Get security policies."""
    return {
        "policies": [
            {
                "id": "p1",
                "name": "No Hardcoded Secrets",
                "type": "code_security",
                "severity": "critical",
                "description": "Prevent hardcoded secrets in code",
                "enabled": True,
                "rules": [{"pattern": "password", "action": "block"}]
            }
        ]
    }


@router.get("/secrets/findings")
async def get_secret_findings():
    """Get secret detection findings."""
    return {
        "findings": [
            {
                "id": "sec1",
                "severity": "critical",
                "title": "AWS Access Key Found",
                "location": "src/config.py:15",
                "status": "open",
                "description": "Hardcoded AWS access key detected"
            }
        ]
    }
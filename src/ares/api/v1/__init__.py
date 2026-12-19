"""ARES API v1 endpoints."""

from fastapi import APIRouter, Depends, HTTPException, File, Form, UploadFile
from sqlalchemy import select, update
from ares.db.database import get_db
from ares.db import (
    scans_table,
    findings_table,
    audit_logs_table,
    policies_table,
    sboms_table,
    threat_models_state_table,
    remediation_records_table,
)
from uuid import uuid4
from datetime import datetime
import asyncio
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

router = APIRouter()


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


# Upload and scan limits (override with ARES_* environment variables)
MAX_UPLOAD_MB = _int_env("ARES_MAX_UPLOAD_MB", 25)
MAX_BATCH_MB = _int_env("ARES_MAX_BATCH_MB", 100)
MAX_BATCH_FILES = _int_env("ARES_MAX_BATCH_FILES", 500)
MAX_SCAN_FILES = _int_env("ARES_SCAN_MAX_FILES", 2000)
MAX_SCAN_TOTAL_MB = _int_env("ARES_SCAN_MAX_TOTAL_MB", 100)
PER_FILE_SCAN_MB = _int_env("ARES_PER_FILE_SCAN_MB", 5)
MAX_FINDINGS_PER_FILE = _int_env("ARES_MAX_FINDINGS_PER_FILE", 5000)

_SCAN_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".json", ".yaml", ".yml", ".txt", ".tf", ".sh", ".html", ".toml", ".ini", ".cfg", ".env"}
_SCAN_NAMES = {"dockerfile", ".env", "makefile"}
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".mypy_cache", ".pytest_cache"}

# ---------------------------------------------------------------------------
# Default workspace state (seeded into SQLite on first run)
# ---------------------------------------------------------------------------
_DEFAULT_POLICIES = [
    {"id": "p1", "name": "No Hardcoded Secrets", "type": "code_security", "severity": "critical", "description": "Block credentials committed in source files.", "enabled": True},
    {"id": "p2", "name": "Parameterized Queries Only", "type": "code_security", "severity": "high", "description": "Reject SQL strings built with concatenation.", "enabled": True},
    {"id": "p3", "name": "TLS Everywhere", "type": "transport", "severity": "high", "description": "Disallow disabled certificate verification and plain HTTP.", "enabled": True},
    {"id": "p4", "name": "No Dynamic Code Execution", "type": "code_security", "severity": "high", "description": "Flag eval() and exec() in production code.", "enabled": True},
    {"id": "p5", "name": "Debug Mode Off", "type": "configuration", "severity": "medium", "description": "Debug flags must be off outside development.", "enabled": False},
]

_DEFAULT_SBOMS = [
    {"id": "sbom-react", "component_name": "react", "version": "18.2.0", "supplier": "Meta", "licenses": ["MIT"], "vulnerabilities": [], "purl": "pkg:npm/react@18.2.0"},
    {"id": "sbom-fastapi", "component_name": "fastapi", "version": "0.128.4", "supplier": "Sebastian Ramirez", "licenses": ["MIT"], "vulnerabilities": [], "purl": "pkg:pypi/fastapi@0.128.4"},
]

_THREATS_BY_ARCH = {
    "web_app": [
        {"name": "Credential stuffing", "stride": "Spoofing", "likelihood": "high", "impact": "high"},
        {"name": "Injection attacks", "stride": "Tampering", "likelihood": "high", "impact": "critical"},
        {"name": "Broken access control", "stride": "Elevation of Privilege", "likelihood": "medium", "impact": "high"},
        {"name": "Session hijacking", "stride": "Spoofing", "likelihood": "medium", "impact": "high"},
    ],
    "api": [
        {"name": "Broken object level authorization", "stride": "Elevation of Privilege", "likelihood": "high", "impact": "high"},
        {"name": "Excessive data exposure", "stride": "Information Disclosure", "likelihood": "medium", "impact": "high"},
        {"name": "Rate limit bypass", "stride": "Denial of Service", "likelihood": "medium", "impact": "medium"},
    ],
    "cloud": [
        {"name": "Public storage bucket", "stride": "Information Disclosure", "likelihood": "high", "impact": "critical"},
        {"name": "Over-privileged IAM role", "stride": "Elevation of Privilege", "likelihood": "medium", "impact": "high"},
        {"name": "Exposed management port", "stride": "Elevation of Privilege", "likelihood": "medium", "impact": "high"},
    ],
    "mobile": [
        {"name": "Insecure local storage", "stride": "Information Disclosure", "likelihood": "medium", "impact": "high"},
        {"name": "Weak transport security", "stride": "Tampering", "likelihood": "medium", "impact": "high"},
    ],
}

# Maps a finding to a STRIDE threat category (first match wins).
# CWE numbers use word boundaries so CWE-79 does not match CWE-798.
_THREAT_RULES = [
    (r"\bsql\b|sql_injection|\bcwe-89\b", "Injection attacks", "Tampering"),
    (r"\bxss\b|cross-site|innerhtml|\bcwe-79\b", "Cross-site scripting", "Tampering"),
    (r"secret|password|token|private key|aws access|credential|\bcwe-798\b|\bcwe-321\b", "Credential exposure", "Spoofing"),
    (r"command|eval|code_injection|\bshell\b|\bcwe-78\b|\bcwe-95\b", "Command and code execution", "Elevation of Privilege"),
    (r"clickjack|\bframe\b|\bcwe-1021\b", "Clickjacking", "Spoofing"),
    (r"\btls\b|https|transport|\bverify\b|\bcwe-295\b|\bcwe-319\b", "Transport interception", "Information Disclosure"),
    (r"cookie|\bcors\b|\bcwe-614\b|\bcwe-1004\b|\bcwe-942\b", "Session and browser trust abuse", "Tampering"),
    (r"header|misconfig|debug|disclos|\bcwe-693\b|\bcwe-489\b|\bcwe-200\b", "Security misconfiguration", "Information Disclosure"),
    (r"hash|crypto|\bcwe-327\b", "Weak cryptography", "Tampering"),
]


async def _audit(db, action: str, user: str = "analyst", ip: str = "127.0.0.1", detail: str = "") -> None:
    """Write an audit event to the database."""
    await db.execute(audit_logs_table.insert().values({
        "id": str(uuid4()),
        "action": action,
        "user": user,
        "timestamp": datetime.utcnow(),
        "ip_address": ip,
        "detail": detail,
    }))
    await db.commit()


async def seed_state(db) -> None:
    """Seed default policies, SBOM components, and the first audit event."""
    res = await db.execute(select(audit_logs_table).limit(1))
    if res.fetchone() is None:
        await db.execute(audit_logs_table.insert().values({
            "id": "audit-seed",
            "action": "system_started",
            "user": "system",
            "timestamp": datetime.utcnow(),
            "ip_address": "127.0.0.1",
            "detail": "ARES API started",
        }))
    res = await db.execute(select(policies_table).limit(1))
    if res.fetchone() is None:
        for p in _DEFAULT_POLICIES:
            await db.execute(policies_table.insert().values(**p))
    res = await db.execute(select(sboms_table).limit(1))
    if res.fetchone() is None:
        for s in _DEFAULT_SBOMS:
            await db.execute(sboms_table.insert().values(**s))
    await db.commit()


# ---------------------------------------------------------------------------
# Built-in content scanner (runs with no external CLI)
# ---------------------------------------------------------------------------
_RULES = [
    ("AWS Access Key", "critical", "CWE-798", r"AKIA[0-9A-Z]{16}", "secret", 9.8,
     "Hardcoded AWS access key found.", "Move the key to a secrets manager and rotate it."),
    ("Private Key Material", "critical", "CWE-321", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "secret", 9.8,
     "Private key material committed in the file.", "Remove the key, rotate it, and load it from a secure vault."),
    ("GitHub Token", "critical", "CWE-798", r"gh[pousr]_[A-Za-z0-9]{20,}", "secret", 9.1,
     "Hardcoded GitHub token found.", "Revoke the token and use repository secrets."),
    ("Slack Token", "high", "CWE-798", r"xox[baprs]-[A-Za-z0-9-]{10,}", "secret", 7.5,
     "Hardcoded Slack token found.", "Revoke the token and use a secret store."),
    ("Hardcoded Password", "high", "CWE-798", r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]", "secret", 7.5,
     "Password literal found in code.", "Load the password from environment variables or a vault."),
    ("Hardcoded API Key", "high", "CWE-798", r"(?i)(api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "secret", 7.5,
     "API key or token literal found in code.", "Use environment variables or a secret manager."),
    ("SQL Injection Risk", "high", "CWE-89", r"(?i)(select|insert|update|delete)\b[^\n]*(\+\s*[a-zA-Z_]|\{[a-zA-Z_])", "sql_injection", 8.6,
     "SQL query built with concatenation or interpolation.", "Use parameterized queries or an ORM."),
    ("Dangerous eval()", "high", "CWE-95", r"\beval\s*\(", "code_injection", 8.0,
     "Dynamic code execution via eval().", "Replace eval() with safe parsing such as json.loads or ast.literal_eval."),
    ("Command Injection Risk", "high", "CWE-78", r"(os\.system\s*\(|subprocess\.(call|run|Popen)\s*\([^\n]*shell\s*=\s*True)", "command_injection", 8.0,
     "Shell command built unsafely.", "Pass an argument list and set shell=False."),
    ("XSS via innerHTML", "medium", "CWE-79", r"(innerHTML\s*=|dangerouslySetInnerHTML)", "xss", 6.1,
     "HTML assigned without sanitization.", "Sanitize the value or use textContent."),
    ("TLS Verification Disabled", "medium", "CWE-295", r"(verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", "insecure_tls", 5.9,
     "TLS certificate verification is disabled.", "Enable certificate verification (verify=True)."),
    ("Debug Mode Enabled", "medium", "CWE-489", r"(?i)debug\s*=\s*True", "security_misconfig", 5.3,
     "Debug mode enabled in code.", "Turn debug off for production deployments."),
    ("Weak Hash Algorithm", "low", "CWE-327", r"(?i)\b(md5|sha1)\s*\(", "weak_crypto", 3.7,
     "Weak hash algorithm used.", "Use SHA-256, bcrypt, or argon2."),
    ("Insecure HTTP URL", "low", "CWE-319", r"http://(?!localhost|127\.0\.0\.1)", "insecure_transport", 3.1,
     "Cleartext HTTP URL found.", "Use HTTPS."),
]

_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _compile_rules():
    compiled = []
    for title, sev, cwe, pattern, vtype, cvss, desc, rec in _RULES:
        compiled.append((title, sev, cwe, re.compile(pattern), vtype, cvss, desc, rec))
    return compiled


_COMPILED_RULES = _compile_rules()


def scan_content(text: str, filename: str):
    """Scan text content with built-in rules. Returns list of finding dicts."""
    results = []
    seen = set()
    lines = text.splitlines()
    for idx, line in enumerate(lines, 1):
        for title, sev, cwe, rx, vtype, cvss, desc, rec in _COMPILED_RULES:
            if rx.search(line):
                key = (title, idx)
                if key in seen:
                    continue
                seen.add(key)
                if len(results) >= MAX_FINDINGS_PER_FILE:
                    return results
                results.append({
                    "title": title,
                    "severity": sev,
                    "cwe_id": cwe,
                    "vulnerability_type": vtype,
                    "cvss_score": str(cvss),
                    "description": desc,
                    "recommendation": rec,
                    "line_number": idx,
                    "code_snippet": line.strip()[:200],
                    "location": f"{filename}:{idx}",
                })
    return results


async def _ingest_sbom(db, filename: str, text: str) -> int:
    """Extract components from requirements.txt or package.json into the SBOM table."""
    lower = filename.lower()
    comps = []
    try:
        if lower.endswith("requirements.txt") or (lower.endswith(".txt") and "==" in text):
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s*[=<>!~]+\s*([A-Za-z0-9_.\-]+)", line)
                if m:
                    name, ver = m.group(1), m.group(2)
                    comps.append({
                        "id": f"sbom-{name}-{ver}",
                        "component_name": name,
                        "version": ver,
                        "supplier": "pypi",
                        "licenses": ["Unknown"],
                        "vulnerabilities": [],
                        "purl": f"pkg:pypi/{name}@{ver}",
                    })
        elif lower.endswith("package.json"):
            data = json.loads(text)
            deps = {}
            deps.update(data.get("dependencies", {}) or {})
            deps.update(data.get("devDependencies", {}) or {})
            for name, ver in deps.items():
                clean = str(ver).lstrip("^~")
                comps.append({
                    "id": f"sbom-{name}-{clean}",
                    "component_name": name,
                    "version": clean,
                    "supplier": "npm",
                    "licenses": ["Unknown"],
                    "vulnerabilities": [],
                    "purl": f"pkg:npm/{name}@{clean}",
                })
    except Exception:
        comps = []
    added = 0
    for comp in comps:
        existing = await db.execute(
            select(sboms_table.c.id).where(sboms_table.c.component_name == comp["component_name"])
        )
        if existing.fetchone() is None:
            await db.execute(sboms_table.insert().values(**comp))
            added += 1
    if added:
        await db.commit()
    return added


def _sbom_dict(row) -> dict:
    return {
        "id": row.id,
        "component_name": row.component_name,
        "version": row.version,
        "supplier": row.supplier,
        "licenses": row.licenses or [],
        "vulnerabilities": row.vulnerabilities or [],
        "purl": row.purl,
    }


def _web_scan(target: str):
    """Passive web check with the Python standard library. No external tools."""
    if not re.match(r"^https?://", target or ""):
        raise ValueError("Web scan needs a URL that starts with http:// or https://")
    req = urllib.request.Request(target, headers={"User-Agent": "ARES-Scanner/1.0"})
    ctx = ssl.create_default_context()
    try:
        resp = urllib.request.urlopen(req, timeout=8, context=ctx)
    except urllib.error.HTTPError as e:
        resp = e
    except Exception as e:
        raise ValueError(f"Could not reach {target}: {e}")
    headers = {k.lower(): v for k, v in resp.headers.items()}
    try:
        body = resp.read(60000).decode("utf-8", errors="ignore")
    except Exception:
        body = ""
    is_https = target.lower().startswith("https://")
    host = (urllib.parse.urlparse(target).hostname or "").lower()
    is_local = host in ("localhost", "127.0.0.1", "::1")
    found = []

    def add(title, sev, cwe, vtype, cvss, desc, rec, evidence):
        found.append({
            "title": title, "severity": sev, "cwe_id": cwe, "vulnerability_type": vtype,
            "cvss_score": str(cvss), "description": desc, "recommendation": rec,
            "line_number": None, "code_snippet": evidence[:200],
            "location": f"{target} [response headers]",
        })

    if "x-content-type-options" not in headers:
        add("Missing X-Content-Type-Options Header", "low", "CWE-693", "security_misconfig", 3.1,
            "The response does not set X-Content-Type-Options: nosniff. Browsers may guess the MIME type.",
            "Add X-Content-Type-Options: nosniff to all responses.", "x-content-type-options: (absent)")
    csp = headers.get("content-security-policy")
    if "x-frame-options" not in headers and not re.search(r"frame-ancestors", csp or ""):
        add("Missing Clickjacking Protection", "medium", "CWE-1021", "clickjacking", 4.3,
            "Neither X-Frame-Options nor CSP frame-ancestors is set. Another site can frame this page.",
            "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.", "x-frame-options: (absent)")
    if not csp:
        add("Missing Content-Security-Policy", "medium", "CWE-693", "security_misconfig", 5.3,
            "The response has no Content-Security-Policy. The browser has no script source limit.",
            "Add a restrictive Content-Security-Policy.", "content-security-policy: (absent)")
    elif "'unsafe-inline'" in csp and "script-src" in csp:
        add("CSP Allows Inline Scripts", "medium", "CWE-79", "xss", 5.4,
            "The CSP script-src contains 'unsafe-inline'. Injected inline scripts can run.",
            "Remove 'unsafe-inline' from script-src and use nonces or hashes.", f"content-security-policy: {csp}")
    if is_https and "strict-transport-security" not in headers:
        add("Missing HSTS Header", "medium", "CWE-319", "insecure_transport", 5.9,
            "The HTTPS response has no Strict-Transport-Security header.",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.", "strict-transport-security: (absent)")
    if target.lower().startswith("http://") and not is_local:
        add("Cleartext HTTP Target", "low", "CWE-319", "insecure_transport", 3.1,
            "The page is served over plain HTTP.", "Serve the site over HTTPS and redirect HTTP to HTTPS.", target)
    for cookie in resp.headers.get_all("Set-Cookie") or []:
        if "secure" not in cookie.lower():
            add("Cookie Without Secure Flag", "medium", "CWE-614", "security_misconfig", 4.3,
                "A cookie is sent without the Secure attribute.", "Add the Secure attribute to every cookie.", cookie[:200])
        if "httponly" not in cookie.lower():
            add("Cookie Without HttpOnly Flag", "medium", "CWE-1004", "security_misconfig", 4.3,
                "A cookie is readable by JavaScript.", "Add the HttpOnly attribute to session cookies.", cookie[:200])
    if (headers.get("access-control-allow-origin") or "").strip() == "*":
        add("Wildcard CORS Policy", "medium", "CWE-942", "security_misconfig", 5.3,
            "Access-Control-Allow-Origin is set to *. Any site can read cross-origin responses.",
            "Allow only trusted origins.", "access-control-allow-origin: *")
    server = headers.get("server", "")
    if re.search(r"\d", server):
        add("Server Version Disclosed", "low", "CWE-200", "information_disclosure", 3.7,
            "The Server header shows a version string.", "Remove or genericize the Server header.", f"server: {server}")
    if "x-powered-by" in headers:
        add("X-Powered-By Header Disclosed", "low", "CWE-200", "information_disclosure", 3.1,
            "The X-Powered-By header reveals the stack.", "Remove the X-Powered-By header.", f"x-powered-by: {headers['x-powered-by']}")
    return found


def _is_scan_target(label: str, raw: bytes | None = None) -> bool:
    """Return True if a folder-upload file should be scanned."""
    parts = label.lower().replace("\\", "/").split("/")
    if any(p in _SKIP_DIRS for p in parts[:-1]):
        return False
    base = parts[-1]
    if os.path.splitext(base)[1] not in _SCAN_EXTS and base not in _SCAN_NAMES:
        return False
    if raw is not None and b"\x00" in raw[:4096]:
        return False
    return True


def _scan_path(target: str):
    """Scan a local file or folder with the built-in rules."""
    if os.path.isfile(target):
        files = [(target, os.path.basename(target))]
    elif os.path.isdir(target):
        files = []
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if len(files) >= MAX_SCAN_FILES:
                    break
                if os.path.splitext(fn)[1].lower() not in _SCAN_EXTS and fn.lower() not in _SCAN_NAMES:
                    continue
                p = os.path.join(dirpath, fn)
                files.append((p, os.path.relpath(p, target).replace("\\", "/")))
    else:
        raise ValueError(f"Path not found on the server: {target}. Use Upload file for a single file.")
    found = []
    total = 0
    for p, label in files:
        try:
            if os.path.getsize(p) > PER_FILE_SCAN_MB * 1024 * 1024:
                continue
            if total > MAX_SCAN_TOTAL_MB * 1024 * 1024:
                break
            text = open(p, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        total += len(text)
        found.extend(scan_content(text, label))
    return found


async def _store_scan(db, target, target_type, found, config=None):
    """Save a scan and its findings. Returns (scan_id, out_findings)."""
    scan_id = str(uuid4())
    now = datetime.utcnow()
    await db.execute(scans_table.insert().values({
        "id": scan_id, "target": target, "target_type": target_type, "status": "completed",
        "created_at": now, "completed_at": now, "duration_seconds": 1,
        "findings_count": len(found), "config": config or {},
    }))
    out = []
    for f in found:
        fid = str(uuid4())
        row = {
            "id": fid, "scan_id": scan_id, "vulnerability_type": f.get("vulnerability_type", "unknown"),
            "severity": f.get("severity", "medium"), "confidence": "high", "title": f.get("title", "Finding"),
            "description": f.get("description", ""), "recommendation": f.get("recommendation", ""),
            "location": f.get("location"), "line_number": f.get("line_number"),
            "code_snippet": f.get("code_snippet"),
            "cvss_score": str(f.get("cvss_score")) if f.get("cvss_score") is not None else None,
            "cwe_id": f.get("cwe_id"), "severity_rank": _SEVERITY_RANK.get(f.get("severity", "medium"), 3),
        }
        await db.execute(findings_table.insert().values(row))
        out.append({"id": fid, **f})
    await db.commit()
    return scan_id, out


# ---------------------------------------------------------------------------
# Basic endpoints
# ---------------------------------------------------------------------------
@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "ares"}


@router.get("/scanners")
async def list_scanners():
    """List available scanners."""
    return {"scanners": ["builtin", "zap", "semgrep", "trivy"]}


@router.get("/limits")
async def get_limits():
    """Return the active upload and scan limits."""
    return {
        "max_upload_mb": MAX_UPLOAD_MB,
        "max_batch_mb": MAX_BATCH_MB,
        "max_batch_files": MAX_BATCH_FILES,
        "max_scan_files": MAX_SCAN_FILES,
        "max_scan_total_mb": MAX_SCAN_TOTAL_MB,
        "per_file_scan_mb": PER_FILE_SCAN_MB,
        "max_findings_per_file": MAX_FINDINGS_PER_FILE,
    }


# ---------------------------------------------------------------------------
# File upload + scan
# ---------------------------------------------------------------------------
@router.post("/upload")
async def upload_file(file: UploadFile = File(...), db=Depends(get_db)):
    """Upload a source or config file and scan it with the built-in engine."""
    raw = await file.read()
    if len(raw) > MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File too large (max {MAX_UPLOAD_MB} MB)")
    filename = file.filename or "uploaded_file"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="ignore")

    found = scan_content(text, filename)
    scan_id = str(uuid4())
    now = datetime.utcnow()

    scan_data = {
        "id": scan_id,
        "target": filename,
        "target_type": "file",
        "status": "completed",
        "created_at": now,
        "completed_at": now,
        "duration_seconds": 1,
        "findings_count": len(found),
        "config": {"filename": filename, "size": len(raw), "scan_types": ["file"]},
    }
    await db.execute(scans_table.insert().values(scan_data))

    out_findings = []
    for f in found:
        fid = str(uuid4())
        row = {
            "id": fid,
            "scan_id": scan_id,
            "vulnerability_type": f["vulnerability_type"],
            "severity": f["severity"],
            "confidence": "high",
            "title": f["title"],
            "description": f["description"],
            "recommendation": f["recommendation"],
            "location": f["location"],
            "line_number": f["line_number"],
            "code_snippet": f["code_snippet"],
            "cvss_score": f["cvss_score"],
            "cwe_id": f["cwe_id"],
            "severity_rank": _SEVERITY_RANK.get(f["severity"], 3),
        }
        await db.execute(findings_table.insert().values(row))
        out_findings.append({"id": fid, **f})

    await db.commit()
    added = await _ingest_sbom(db, filename, text)
    await _audit(db, "file_uploaded", detail=f"{filename} ({len(found)} findings, +{added} SBOM components)")

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in found:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "scan_id": scan_id,
        "filename": filename,
        "size": len(raw),
        "status": "completed",
        "findings_count": len(found),
        "severity_counts": counts,
        "findings": out_findings,
        "created_at": now.isoformat(),
    }


@router.post("/upload/batch")
async def upload_folder(files: list[UploadFile] = File(...), paths: str | None = Form(None), db=Depends(get_db)):
    """Upload a folder or many files and scan them in one pass."""
    if not files:
        raise HTTPException(status_code=400, detail="No files were uploaded.")
    if len(files) > MAX_BATCH_FILES:
        raise HTTPException(status_code=413, detail=f"Too many files (max {MAX_BATCH_FILES} files per upload).")
    labels = []
    if paths:
        try:
            parsed = json.loads(paths)
            if isinstance(parsed, list):
                labels = [str(p) for p in parsed]
        except (TypeError, ValueError):
            labels = []

    all_findings = []
    total_size = 0
    files_scanned = 0
    files_skipped = 0
    sbom_added = 0
    root = ""
    for i, f in enumerate(files):
        raw = await f.read()
        total_size += len(raw)
        if total_size > MAX_BATCH_MB * 1024 * 1024:
            raise HTTPException(status_code=413, detail=f"Upload is larger than {MAX_BATCH_MB} MB in total.")
        if len(raw) > MAX_UPLOAD_MB * 1024 * 1024:
            raise HTTPException(status_code=413, detail=f"File {f.filename} is larger than {MAX_UPLOAD_MB} MB.")
        label = labels[i] if i < len(labels) and labels[i] else (f.filename or f"file_{i + 1}")
        label = label.replace("\\", "/").lstrip("/")
        while label.startswith("./"):
            label = label[2:]
        if not label:
            label = f"file_{i + 1}"
        if not root and "/" in label:
            root = label.split("/")[0]
        if not _is_scan_target(label, raw):
            files_skipped += 1
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", errors="ignore")
        all_findings.extend(scan_content(text, label))
        sbom_added += await _ingest_sbom(db, label, text)
        files_scanned += 1

    if files_scanned == 0:
        raise HTTPException(status_code=400, detail="No scannable files were found. Upload source or config files such as .py, .js, .json, or .yaml.")

    now = datetime.utcnow()
    if len(files) == 1:
        target = labels[0].replace("\\", "/").split("/")[-1] if labels else (files[0].filename or "uploaded_file")
        target_type = "file"
    else:
        target = f"{root}/ ({files_scanned} files)" if root else f"folder upload ({files_scanned} files)"
        target_type = "folder"

    scan_id, out = await _store_scan(db, target, target_type, all_findings, {
        "files": files_scanned, "skipped": files_skipped, "size": total_size, "scan_types": ["file"],
    })
    await _audit(db, "folder_uploaded" if target_type == "folder" else "file_uploaded",
                 detail=f"{target} ({files_scanned} files, {len(out)} findings, +{sbom_added} SBOM components)")

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "scan_id": scan_id,
        "filename": target,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "size": total_size,
        "status": "completed",
        "findings_count": len(out),
        "severity_counts": counts,
        "findings": out,
        "sbom_added": sbom_added,
        "created_at": now.isoformat(),
    }


# ---------------------------------------------------------------------------
# External scanner endpoints (call the scanner modules)
# ---------------------------------------------------------------------------
@router.post("/scan/trivy")
async def run_trivy_scan(request: dict, db=Depends(get_db)):
    """Run a Trivy scan."""
    try:
        from ares.scanners.trivy import TrivyScanner
        scanner = TrivyScanner()
        result = scanner.scan(
            target=request.get("target", "test"),
            target_type=request.get("target_type", "dependency"),
            mode=request.get("mode", "dependency"),
        )
        await _audit(db, "trivy_scan", detail=str(request.get("target", "test")))
        return result.to_dict()
    except FileNotFoundError:
        target = str(request.get("target", "."))
        if os.path.exists(target):
            added = 0
            if os.path.isfile(target):
                try:
                    added = await _ingest_sbom(
                        db, os.path.basename(target), open(target, encoding="utf-8", errors="ignore").read()
                    )
                except OSError:
                    pass
            elif os.path.isdir(target):
                for fn in ("requirements.txt", "package.json"):
                    p = os.path.join(target, fn)
                    if os.path.isfile(p):
                        try:
                            added += await _ingest_sbom(
                                db, fn, open(p, encoding="utf-8", errors="ignore").read()
                            )
                        except OSError:
                            pass
            await _audit(db, "dependency_sbom_ingest", detail=f"{target} (+{added} components)")
            return {"scanner": "builtin-sbom", "status": "completed", "findings": [], "sbom_added": added,
                    "message": f"Trivy CLI is not installed. ARES parsed the manifest instead and added {added} components to the SBOM."}
        return {"error": "Trivy CLI is not installed and the path was not found. Upload requirements.txt or package.json instead.", "status": "error", "findings": []}
    except Exception as e:
        return {"error": str(e), "status": "error", "findings": []}


@router.post("/scan/zap")
async def run_zap_scan(request: dict, db=Depends(get_db)):
    """Run a ZAP scan."""
    try:
        from ares.scanners.zap import ZapScanner
        scanner = ZapScanner()
        result = scanner.scan(
            target=request.get("target", "http://localhost"),
            scan_type=request.get("scan_type", "baseline"),
        )
        await _audit(db, "zap_scan", detail=str(request.get("target", "http://localhost")))
        return result.to_dict()
    except Exception as e:
        return {"error": str(e), "status": "error", "findings": []}


@router.post("/scan/semgrep")
async def run_semgrep_scan(request: dict, db=Depends(get_db)):
    """Run a Semgrep scan. Falls back to the built-in rules when the CLI is missing."""
    try:
        from ares.scanners.semgrep import SemgrepScanner
        scanner = SemgrepScanner()
        result = scanner.scan(
            target=request.get("target", "src"),
            target_type=request.get("target_type", "file_path"),
            profile=request.get("scan_mode", "full"),
        )
        await _audit(db, "semgrep_scan", detail=str(request.get("target", "src")))
        return result.to_dict()
    except FileNotFoundError:
        target = str(request.get("target", "src"))
        try:
            found = await asyncio.to_thread(_scan_path, target)
        except ValueError as e:
            return {"error": str(e), "status": "error", "findings": []}
        scan_id, out = await _store_scan(db, target, "file_path", found, request)
        await _audit(db, "semgrep_fallback_scan", detail=f"{target} ({len(found)} findings)")
        return {"scanner": "builtin", "status": "completed", "scan_id": scan_id, "target": target,
                "findings": out, "message": f"Semgrep CLI is not installed. The built-in scanner found {len(found)} findings."}
    except Exception as e:
        return {"error": str(e), "status": "error", "findings": []}


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------
@router.get("/scanner/scan")
async def list_scans_redirect(db=Depends(get_db)):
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
                "target_type": s.target_type,
            }
            for s in scans
        ],
        "total": len(scans),
    }


@router.post("/scanner/scan")
async def create_scan(request: dict, db=Depends(get_db)):
    """Create a scan and run the built-in engine for the selected type."""
    target = str(request.get("repo_url", "") or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Enter a target first.")
    scan_types = request.get("scan_types") or ["sast"]
    stype = scan_types[0] if isinstance(scan_types, list) else str(scan_types)

    found = []
    if stype in ("dast", "web", "zap"):
        target_type = "web"
        try:
            found = await asyncio.to_thread(_web_scan, target)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        try:
            found = await asyncio.to_thread(_scan_path, target)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        target_type = "file" if os.path.isfile(target) else "directory"

    scan_id, out = await _store_scan(db, target, target_type, found, request)
    await _audit(db, "scan_created", detail=f"{target} ({len(found)} findings)")
    return {
        "scan_id": scan_id,
        "status": "completed",
        "target": target,
        "scan_types": scan_types,
        "findings_count": len(found),
        "findings": out,
        "created_at": datetime.utcnow().isoformat(),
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
            "target_type": scan.target_type,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        }
    return {"scan_id": scan_id, "status": "not_found", "progress": 0, "findings_count": 0}


@router.get("/scanner/scan/{scan_id}/findings")
async def get_scan_findings(scan_id: str, db=Depends(get_db)):
    """Get findings for a scan."""
    result = await db.execute(select(findings_table).where(findings_table.c.scan_id == scan_id))
    findings = result.fetchall()
    return {"scan_id": scan_id, "findings": [_finding_dict(f) for f in findings], "total": len(findings)}


def _finding_dict(f):
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "severity": f.severity,
        "title": f.title,
        "vulnerability_type": f.vulnerability_type,
        "location": f.location,
        "status": "remediated" if (getattr(f, "verification_status", None) == "remediated") else "open",
        "cvss": float(f.cvss_score) if f.cvss_score else None,
        "description": f.description,
        "recommendation": f.recommendation,
        "cwe_id": f.cwe_id,
        "line_number": f.line_number,
        "code_snippet": f.code_snippet,
        "verification_status": getattr(f, "verification_status", "pending") or "pending",
        "discovered": f.created_at.isoformat() if getattr(f, "created_at", None) else None,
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
                "target_type": s.target_type,
            }
            for s in scans
        ],
        "total": len(scans),
    }


@router.get("/findings")
async def list_findings(severity: str | None = None, db=Depends(get_db)):
    """List all findings, optionally filtered by severity."""
    result = await db.execute(select(findings_table).order_by(findings_table.c.severity_rank.desc()))
    findings = result.fetchall()
    if severity:
        findings = [f for f in findings if f.severity == severity]
    return {"findings": [_finding_dict(f) for f in findings], "total": len(findings)}


# ---------------------------------------------------------------------------
# Attack graph (derived from real scan findings)
# ---------------------------------------------------------------------------
@router.post("/attack-graph")
async def create_attack_graph(request: dict):
    """Create attack graph metadata."""
    return {
        "graph_id": str(uuid4()),
        "scan_id": request.get("scan_id"),
        "created_at": datetime.utcnow().isoformat(),
    }


@router.get("/attack-graph/{scan_id}")
async def get_attack_graph(scan_id: str, db=Depends(get_db)):
    """Build an attack graph from findings of a scan."""
    result = await db.execute(select(findings_table).where(findings_table.c.scan_id == scan_id))
    findings = result.fetchall()

    nodes = []
    edges = []
    if findings:
        root_id = "target"
        target_name = scan_id[:8]
        sres = await db.execute(select(scans_table).where(scans_table.c.id == scan_id))
        row = sres.fetchone()
        if row:
            target_name = row.target
        nodes.append({"id": root_id, "label": target_name, "type": "asset", "severity": "info"})
        for i, f in enumerate(findings[:24]):
            nid = f"f{i}"
            label = (f.title or "Finding")[:33]
            nodes.append({"id": nid, "label": label, "type": "vulnerability", "severity": f.severity or "medium"})
            edges.append({"from": root_id, "to": nid, "type": "exposes", "weight": 1.0})
        # link findings of the same vulnerability type as chains
        by_type = {}
        for i, f in enumerate(findings[:24]):
            by_type.setdefault(f.vulnerability_type or f.title, []).append(f"f{i}")
        for _t, ids in by_type.items():
            for a, b in zip(ids, ids[1:]):
                edges.append({"from": a, "to": b, "type": "chains", "weight": 0.6})
    else:
        # demonstration graph when the scan has no findings
        nodes = [
            {"id": "n1", "label": "Public Entry Point", "type": "asset", "severity": "info"},
            {"id": "n2", "label": "SQL Injection", "type": "vulnerability", "severity": "critical"},
            {"id": "n3", "label": "XSS", "type": "vulnerability", "severity": "high"},
            {"id": "n4", "label": "Exposed Secrets", "type": "vulnerability", "severity": "high"},
        ]
        edges = [
            {"from": "n1", "to": "n2", "type": "exploit", "weight": 0.9},
            {"from": "n1", "to": "n3", "type": "exploit", "weight": 0.8},
            {"from": "n2", "to": "n4", "type": "chains", "weight": 0.6},
        ]
    return {"scan_id": scan_id, "nodes": nodes, "edges": edges, "generated_at": datetime.utcnow().isoformat()}


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------
def _build_remediation(finding) -> dict:
    title = (getattr(finding, "title", "") or "").lower()
    vtype = (getattr(finding, "vulnerability_type", "") or "").lower()
    location = getattr(finding, "location", None) or "file"
    blob = f"{title} {vtype}"

    if "secret" in blob or "password" in blob or "token" in blob or "key" in blob:
        patch = (
            "# Remove the hardcoded credential from source\n"
            "import os\n\n"
            "API_KEY = os.environ[\"API_KEY\"]  # loaded from the environment\n"
        )
        explanation = "Move the literal into an environment variable or secret manager, then rotate the exposed value."
        lang, fix_type = "python", "code_patch"
    elif "sql" in blob:
        patch = (
            "# Use a parameterized query instead of string formatting\n"
            "cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
        )
        explanation = "Parameterized queries stop untrusted input from changing the SQL statement."
        lang, fix_type = "python", "code_patch"
    elif "xss" in blob or "innerhtml" in blob:
        patch = (
            "// Use textContent instead of innerHTML\n"
            "element.textContent = userValue;\n"
        )
        explanation = "textContent escapes HTML, so injected markup is not executed."
        lang, fix_type = "javascript", "code_patch"
    elif "command" in blob or "shell" in blob:
        patch = (
            "# Pass arguments as a list and keep shell=False\n"
            "import subprocess\n"
            "subprocess.run([\"git\", \"status\"], check=True, shell=False)\n"
        )
        explanation = "An argument list with shell=False prevents shell metacharacter injection."
        lang, fix_type = "python", "code_patch"
    elif "eval" in blob or "code_injection" in blob:
        patch = (
            "# Replace eval() with a safe parser\n"
            "import json\n"
            "data = json.loads(payload)\n"
        )
        explanation = "Never evaluate untrusted strings as code. Parse structured data instead."
        lang, fix_type = "python", "code_patch"
    elif "tls" in blob or "verify" in blob:
        patch = (
            "# Keep certificate verification enabled\n"
            "requests.get(url, verify=True, timeout=10)\n"
        )
        explanation = "Certificate verification blocks man-in-the-middle attacks."
        lang, fix_type = "python", "code_patch"
    elif "debug" in blob or "misconfig" in blob:
        patch = (
            "# Disable debug mode for production\n"
            "DEBUG = False\n"
        )
        explanation = "Debug mode exposes stack traces and internal configuration."
        lang, fix_type = "python", "code_patch"
    elif "hash" in blob or "crypto" in blob:
        patch = (
            "# Use a strong hash\n"
            "import hashlib\n"
            "digest = hashlib.sha256(value.encode()).hexdigest()\n"
        )
        explanation = "SHA-256 avoids the collision weaknesses of MD5 and SHA-1."
        lang, fix_type = "python", "code_patch"
    else:
        patch = (
            "# Apply the recommended control\n"
            f"# Location: {location}\n"
            "# Follow the recommendation field of the finding.\n"
        )
        explanation = getattr(finding, "recommendation", None) or "Apply the suggested remediation and re-scan."
        lang, fix_type = "text", "manual"

    rid = f"rem-{getattr(finding, 'id', uuid4())}"
    return {
        "id": rid,
        "finding_id": getattr(finding, "id", None),
        "fix_type": fix_type,
        "language": lang,
        "location": location,
        "patch_content": patch,
        "explanation": explanation,
        "ai_confidence": "high",
        "created_at": datetime.utcnow().isoformat(),
    }


def _remediation_dict(row) -> dict:
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "fix_type": row.fix_type,
        "language": row.language,
        "location": row.location or "file",
        "patch_content": row.patch_content or "",
        "explanation": row.explanation or "",
        "ai_confidence": row.ai_confidence or "high",
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/remediations")
async def list_all_remediations(db=Depends(get_db)):
    """List generated remediations."""
    result = await db.execute(
        select(remediation_records_table).order_by(remediation_records_table.c.created_at.desc())
    )
    return {"remediations": [_remediation_dict(r) for r in result.fetchall()]}


@router.get("/remediations/{finding_id}")
async def get_remediations(finding_id: str, db=Depends(get_db)):
    """Get remediation for a finding."""
    result = await db.execute(select(findings_table).where(findings_table.c.id == finding_id))
    finding = result.fetchone()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    rem = _build_remediation(finding)
    return {"remediations": [rem]}


@router.post("/remediations/{finding_id}/generate")
async def generate_remediation(finding_id: str, request: dict, db=Depends(get_db)):
    """Generate an AI-powered remediation for a finding and save it."""
    result = await db.execute(select(findings_table).where(findings_table.c.id == finding_id))
    finding = result.fetchone()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    rem = _build_remediation(finding)
    existing = await db.execute(
        select(remediation_records_table).where(remediation_records_table.c.id == rem["id"])
    )
    row = existing.fetchone()
    now = datetime.utcnow()
    if row is None:
        await db.execute(remediation_records_table.insert().values({
            "id": rem["id"], "finding_id": finding_id, "fix_type": rem["fix_type"],
            "language": rem["language"], "location": rem["location"],
            "patch_content": rem["patch_content"], "explanation": rem["explanation"],
            "ai_confidence": rem["ai_confidence"], "created_at": now,
        }))
    else:
        await db.execute(
            update(remediation_records_table)
            .where(remediation_records_table.c.id == rem["id"])
            .values(fix_type=rem["fix_type"], language=rem["language"], location=rem["location"],
                    patch_content=rem["patch_content"], explanation=rem["explanation"],
                    ai_confidence=rem["ai_confidence"], created_at=now)
        )
    await db.commit()
    await _audit(db, "remediation_generated", detail=finding.title or finding_id)
    rem["created_at"] = now.isoformat()
    return rem


@router.post("/remediations/{remediation_id}/apply")
async def apply_remediation(remediation_id: str, db=Depends(get_db)):
    """Apply a remediation and mark the finding as remediated."""
    result = await db.execute(
        select(remediation_records_table).where(remediation_records_table.c.id == remediation_id)
    )
    rem = result.fetchone()
    if not rem:
        raise HTTPException(status_code=404, detail="Remediation not found")
    fid = rem.finding_id
    if fid:
        await db.execute(
            update(findings_table)
            .where(findings_table.c.id == fid)
            .values(verification_status="remediated", remediation_id=remediation_id)
        )
        await db.commit()
    await _audit(db, "remediation_applied", detail=remediation_id)
    return {"status": "applied", "remediation_id": remediation_id, "finding_id": fid}


# ---------------------------------------------------------------------------
# Threat models (derived from real findings + architecture baseline)
# ---------------------------------------------------------------------------
def _threats_from_findings(findings) -> list:
    """Build STRIDE threats from open findings."""
    grouped = {}
    for f in findings:
        if getattr(f, "verification_status", None) == "remediated":
            continue
        blob = f"{f.title or ''} {f.vulnerability_type or ''} {f.cwe_id or ''}".lower()
        for pattern, name, stride in _THREAT_RULES:
            if not re.search(pattern, blob):
                continue
            entry = grouped.setdefault(name, {
                "name": name,
                "stride": stride,
                "source": "findings",
                "count": 0,
                "worst_severity": "info",
                "evidence": [],
                "recommendations": [],
            })
            entry["count"] += 1
            sev = (f.severity or "medium").lower()
            if _SEVERITY_RANK.get(sev, 3) > _SEVERITY_RANK.get(entry["worst_severity"], 1):
                entry["worst_severity"] = sev
            if len(entry["evidence"]) < 3:
                entry["evidence"].append(f"{f.title} at {f.location or 'unknown'}")
            rec = f.recommendation
            if rec and rec not in entry["recommendations"] and len(entry["recommendations"]) < 3:
                entry["recommendations"].append(rec)
            break
    threats = []
    severity_impact = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "low"}
    for entry in grouped.values():
        entry["likelihood"] = "high" if entry["count"] >= 3 else "medium"
        entry["impact"] = severity_impact.get(entry.pop("worst_severity"), "medium")
        threats.append(entry)
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    threats.sort(key=lambda t: (order.get(t["impact"], 0), t["count"]), reverse=True)
    return threats


@router.get("/threat-models")
async def get_threat_models(db=Depends(get_db)):
    """List threat models."""
    result = await db.execute(
        select(threat_models_state_table).order_by(threat_models_state_table.c.created_at.desc())
    )
    return {"models": [_threat_model_dict(m) for m in result.fetchall()]}


def _threat_model_dict(row) -> dict:
    return {
        "id": row.id,
        "scan_id": row.scan_id,
        "architecture": row.architecture,
        "risk_score": row.risk_score,
        "threats": row.threats or [],
        "findings_analyzed": row.findings_analyzed or 0,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.post("/threat-models")
async def create_threat_model(request: dict, db=Depends(get_db)):
    """Create a threat model from real findings plus an architecture baseline."""
    architecture = request.get("architecture", "web_app")
    scan_id = request.get("scan_id")

    if scan_id:
        fres = await db.execute(select(findings_table).where(findings_table.c.scan_id == scan_id))
    else:
        fres = await db.execute(select(findings_table))
    findings = fres.fetchall()

    finding_threats = _threats_from_findings(findings)
    baseline = _THREATS_BY_ARCH.get(architecture, _THREATS_BY_ARCH["web_app"])
    covered = {t["name"] for t in finding_threats}
    threats = list(finding_threats)
    for t in baseline:
        if t["name"] not in covered:
            threats.append({**t, "source": "architecture"})

    likelihood_rank = {"high": 3, "medium": 2, "low": 1}
    impact_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    score_total = sum(likelihood_rank.get(t["likelihood"], 2) * impact_rank.get(t["impact"], 2) for t in threats) / max(len(threats), 1)
    risk = "critical" if score_total >= 10 else "high" if score_total >= 7 else "medium" if score_total >= 4 else "low"

    now = datetime.utcnow()
    model = {
        "id": str(uuid4()),
        "scan_id": scan_id,
        "architecture": architecture,
        "risk_score": risk,
        "threats": threats,
        "findings_analyzed": len(findings),
        "created_at": now.isoformat(),
    }
    await db.execute(threat_models_state_table.insert().values({
        "id": model["id"], "scan_id": scan_id or None, "architecture": architecture,
        "risk_score": risk, "threats": threats, "findings_analyzed": len(findings), "created_at": now,
    }))
    await db.commit()
    await _audit(db, "threat_model_created", detail=f"{architecture} ({len(finding_threats)} threats from {len(findings)} findings)")
    return model


@router.get("/threat-models/{model_id}")
async def get_threat_model(model_id: str, db=Depends(get_db)):
    """Get a specific threat model."""
    result = await db.execute(
        select(threat_models_state_table).where(threat_models_state_table.c.id == model_id)
    )
    row = result.fetchone()
    if row:
        return _threat_model_dict(row)
    raise HTTPException(status_code=404, detail="Threat model not found")


# ---------------------------------------------------------------------------
# Compliance (computed from findings)
# ---------------------------------------------------------------------------
@router.get("/compliance")
async def get_compliance_reports(db=Depends(get_db)):
    """Compute compliance scores from current findings."""
    result = await db.execute(select(findings_table))
    findings = [f for f in result.fetchall() if getattr(f, "verification_status", None) != "remediated"]
    c = sum(1 for f in findings if f.severity == "critical")
    h = sum(1 for f in findings if f.severity == "high")
    m = sum(1 for f in findings if f.severity == "medium")
    l = sum(1 for f in findings if f.severity == "low")

    def score(weight_c, weight_h, weight_m, weight_l):
        return max(0, min(100, 100 - c * weight_c - h * weight_h - m * weight_m - l * weight_l))

    frameworks = [
        ("SOC 2", score(18, 9, 4, 1)),
        ("ISO 27001", score(16, 8, 4, 1)),
        ("OWASP Top 10", score(15, 8, 5, 2)),
        ("PCI DSS", score(20, 10, 5, 1)),
    ]
    reports = []
    for i, (name, sc) in enumerate(frameworks):
        status = "compliant" if sc >= 85 else "needs_attention" if sc >= 60 else "at_risk"
        reports.append({
            "id": f"c{i + 1}",
            "framework": name,
            "status": status,
            "score": sc,
            "last_assessed": datetime.utcnow().isoformat(),
            "findings_count": len(findings),
        })
    return {"reports": reports}


# ---------------------------------------------------------------------------
# SBOM
# ---------------------------------------------------------------------------
@router.get("/sboms")
async def get_sboms(db=Depends(get_db)):
    """Get SBOM components."""
    result = await db.execute(select(sboms_table).order_by(sboms_table.c.component_name))
    return {"sboms": [_sbom_dict(s) for s in result.fetchall()]}


# ---------------------------------------------------------------------------
# Audit logs
# ---------------------------------------------------------------------------
@router.get("/audit-logs")
async def get_audit_logs(db=Depends(get_db)):
    """Get audit logs."""
    result = await db.execute(
        select(audit_logs_table).order_by(audit_logs_table.c.timestamp.desc()).limit(200)
    )
    logs = [
        {
            "id": l.id,
            "action": l.action,
            "user": l.user,
            "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            "ip_address": l.ip_address,
            "detail": l.detail or "",
        }
        for l in result.fetchall()
    ]
    return {"logs": logs}


# ---------------------------------------------------------------------------
# Risk assessments (derived from scans + findings)
# ---------------------------------------------------------------------------
@router.get("/risk-assessments")
async def get_risk_assessments(db=Depends(get_db)):
    """Compute risk per scanned target."""
    sres = await db.execute(select(scans_table).order_by(scans_table.c.created_at.desc()))
    scans = sres.fetchall()
    fres = await db.execute(select(findings_table))
    all_findings = fres.fetchall()
    weight = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1}
    assessments = []
    for s in scans[:12]:
        fs = [f for f in all_findings if f.scan_id == s.id and getattr(f, "verification_status", None) != "remediated"]
        score = sum(weight.get(f.severity or "medium", 4) for f in fs)
        score = min(100, score)
        level = "high" if score >= 60 else "medium" if score >= 25 else "low"
        factors = []
        for sev in ("critical", "high", "medium", "low"):
            cnt = sum(1 for f in fs if f.severity == sev)
            if cnt:
                factors.append(f"{cnt} {sev}")
        mitigations = list({(f.recommendation or "Review the finding") for f in fs[:3]})
        assessments.append({
            "id": s.id,
            "asset": s.target,
            "risk_level": level,
            "score": score,
            "factors": factors or ["no_open_findings"],
            "mitigation": mitigations or ["continue_monitoring"],
            "last_updated": s.created_at.isoformat() if s.created_at else None,
        })
    return {"assessments": assessments}


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------
def _policy_dict(row) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "type": row.type,
        "severity": row.severity,
        "description": row.description or "",
        "enabled": bool(row.enabled),
    }


@router.get("/policies")
async def get_policies(db=Depends(get_db)):
    """Get security policies."""
    result = await db.execute(select(policies_table).order_by(policies_table.c.id))
    return {"policies": [_policy_dict(p) for p in result.fetchall()]}


@router.post("/policies/{policy_id}/toggle")
async def toggle_policy(policy_id: str, db=Depends(get_db)):
    """Enable or disable a policy."""
    result = await db.execute(select(policies_table).where(policies_table.c.id == policy_id))
    row = result.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    new_state = not bool(row.enabled)
    await db.execute(
        update(policies_table).where(policies_table.c.id == policy_id).values(enabled=new_state)
    )
    await db.commit()
    await _audit(db, "policy_toggled", detail=f"{row.name} -> {'enabled' if new_state else 'disabled'}")
    updated = await db.execute(select(policies_table).where(policies_table.c.id == policy_id))
    return _policy_dict(updated.fetchone())


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------
@router.get("/secrets/findings")
async def get_secret_findings(db=Depends(get_db)):
    """Secret findings from scans."""
    result = await db.execute(select(findings_table).order_by(findings_table.c.severity_rank.desc()))
    findings = result.fetchall()
    secrets = [f for f in findings if (f.vulnerability_type or "") == "secret"]
    return {"findings": [_finding_dict(f) for f in secrets], "total": len(secrets)}

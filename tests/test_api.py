"""API tests for the ARES dashboard backend.

These tests run the real FastAPI app against a temporary SQLite database.
"""

from fastapi.testclient import TestClient

from ares import create_app
from ares.db import database as db_module

UPLOAD_BODY = (
    b"API_KEY = 'abcdef123456'\n"
    b"password = 'hunter2secret'\n"
    b"import os\n"
    b"os.system(user_input)\n"
)


def _client(monkeypatch, tmp_path):
    monkeypatch.setenv("ARES_DATABASE_PATH", str(tmp_path / "test.db"))
    db_module.get_database.cache_clear()
    return TestClient(create_app())


def _upload(client):
    files = {"file": ("app.py", UPLOAD_BODY, "text/plain")}
    res = client.post("/api/v1/upload", files=files)
    assert res.status_code == 200
    return res.json()


def test_health_and_defaults(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as client:
        assert client.get("/api/v1/health").json()["status"] == "healthy"
        policies = client.get("/api/v1/policies").json()["policies"]
        assert any(p["id"] == "p1" for p in policies)
        sboms = client.get("/api/v1/sboms").json()["sboms"]
        assert any(s["component_name"] == "react" for s in sboms)
        logs = client.get("/api/v1/audit-logs").json()["logs"]
        assert any(l["action"] == "system_started" for l in logs)


def test_upload_scan_and_remediation(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as client:
        data = _upload(client)
        assert data["findings_count"] >= 3
        fid = data["findings"][0]["id"]

        gen = client.post(f"/api/v1/remediations/{fid}/generate", json={})
        assert gen.status_code == 200
        rem = gen.json()
        assert rem["id"] == f"rem-{fid}"
        assert rem["patch_content"]

        listed = client.get("/api/v1/remediations").json()["remediations"]
        assert any(r["id"] == rem["id"] for r in listed)

        applied = client.post(f"/api/v1/remediations/{rem['id']}/apply", json={})
        assert applied.status_code == 200
        assert applied.json()["status"] == "applied"

        findings = client.get("/api/v1/findings").json()["findings"]
        target = next(f for f in findings if f["id"] == fid)
        assert target["verification_status"] == "remediated"
        assert target["status"] == "remediated"


def test_sast_and_dast_validation(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as client:
        src = tmp_path / "vuln.js"
        src.write_text("el.innerHTML = userInput;\neval(payload);\n", encoding="utf-8")
        ok = client.post(
            "/api/v1/scanner/scan",
            json={"repo_url": str(src), "scan_types": ["sast"]},
        )
        assert ok.status_code == 200
        assert ok.json()["findings_count"] >= 2

        missing = client.post(
            "/api/v1/scanner/scan",
            json={"repo_url": "no_such_path_xyz", "scan_types": ["sast"]},
        )
        assert missing.status_code == 400
        assert "Path not found" in missing.json()["detail"]

        bad_url = client.post(
            "/api/v1/scanner/scan",
            json={"repo_url": "ftp://example.com", "scan_types": ["dast"]},
        )
        assert bad_url.status_code == 400


def test_threat_model_uses_real_findings(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as client:
        _upload(client)
        res = client.post("/api/v1/threat-models", json={"architecture": "web_app"})
        assert res.status_code == 200
        model = res.json()
        assert model["findings_analyzed"] >= 3
        assert model["risk_score"] in ("critical", "high", "medium", "low")
        from_findings = [t for t in model["threats"] if t.get("source") == "findings"]
        assert from_findings, "expected threats derived from findings"
        assert any(t["name"] == "Credential exposure" for t in from_findings)
        assert sum(t["count"] for t in from_findings) >= 3

        listed = client.get("/api/v1/threat-models").json()["models"]
        assert any(m["id"] == model["id"] for m in listed)
        single = client.get(f"/api/v1/threat-models/{model['id']}").json()
        assert single["id"] == model["id"]


def test_batch_folder_upload(monkeypatch, tmp_path):
    with _client(monkeypatch, tmp_path) as client:
        lim = client.get("/api/v1/limits").json()
        assert lim["max_upload_mb"] >= 25
        assert lim["max_batch_files"] >= 500

        files = [
            ("files", ("app.py", b"API_KEY = 'abcdef123456'\n", "text/plain")),
            ("files", ("requirements.txt", b"flask==3.0.0\n", "text/plain")),
            ("files", ("logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00", "application/octet-stream")),
        ]
        data = {"paths": '["myproj/src/app.py", "myproj/requirements.txt", "myproj/assets/logo.png"]'}
        res = client.post("/api/v1/upload/batch", files=files, data=data)
        assert res.status_code == 200
        body = res.json()
        assert body["files_scanned"] == 2
        assert body["files_skipped"] == 1
        assert body["findings_count"] >= 1
        assert body["filename"].startswith("myproj/")
        assert any(f["location"].startswith("myproj/src/app.py") for f in body["findings"])

        sboms = [s["component_name"] for s in client.get("/api/v1/sboms").json()["sboms"]]
        assert "flask" in sboms
        logs = client.get("/api/v1/audit-logs").json()["logs"]
        assert logs[0]["action"] == "folder_uploaded"


def test_state_persists_across_restart(monkeypatch, tmp_path):
    env = str(tmp_path / "persist.db")
    monkeypatch.setenv("ARES_DATABASE_PATH", env)
    db_module.get_database.cache_clear()
    with TestClient(create_app()) as client:
        _upload(client)
        p1 = client.post("/api/v1/policies/p1/toggle", json={}).json()
        assert p1["enabled"] is False
        client.post("/api/v1/threat-models", json={"architecture": "api"})
        scan_id = client.get("/api/v1/scans").json()["scans"][0]["id"]

    db_module.get_database.cache_clear()
    with TestClient(create_app()) as client:
        scans = client.get("/api/v1/scans").json()["scans"]
        assert any(s["id"] == scan_id for s in scans)
        policies = {p["id"]: p for p in client.get("/api/v1/policies").json()["policies"]}
        assert policies["p1"]["enabled"] is False
        assert client.get("/api/v1/threat-models").json()["models"]
        logs = client.get("/api/v1/audit-logs").json()["logs"]
        actions = {l["action"] for l in logs}
        assert {"file_uploaded", "policy_toggled", "threat_model_created"} <= actions

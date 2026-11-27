"""HTTP API contract, filtering and error handling."""

from __future__ import annotations

import io

import pytest

pytestmark = pytest.mark.usefixtures("_environment")


def upload(client, fixture_dir, name, *, filename=None, case_reference=None):
    path = fixture_dir / f"{name}.pcap"
    files = {"file": (filename or f"{name}.pcap", path.read_bytes(), "application/octet-stream")}
    data = {"case_reference": case_reference} if case_reference else {}
    return client.post("/api/v1/captures", files=files, data=data)


@pytest.fixture(scope="module")
def analyzed(client, fixture_dir):
    """One fully analysed multi-session capture, shared by the read tests."""
    response = upload(client, fixture_dir, "mixed_soc_capture", case_reference="SIH-DEMO-01")
    assert response.status_code == 201, response.text
    return response.json()


def test_health(client):
    body = client.get("/api/v1/health").json()
    assert body["status"] == "ok"
    assert body["service"] == "SecureMailScope"


def test_readiness_reports_capabilities_honestly(client):
    body = client.get("/api/v1/ready").json()
    assert body["status"] in ("ready", "degraded")
    assert body["capabilities"]["live_capture"] is False
    assert body["capabilities"]["tls_decryption"] is False
    assert body["capabilities"]["external_telemetry"] is False
    assert body["ruleset_hash"]
    assert {check["name"] for check in body["checks"]} >= {
        "database", "job_queue", "ruleset", "storage", "reports"
    }


def test_rules_endpoint_exposes_the_active_policy(client):
    body = client.get("/api/v1/rules").json()
    assert body["rule_count"] == len(body["rules"])
    assert body["version"] == "2026.01.0"
    assert any("RFC 8996" in s for s in body["standards_baseline"])
    rule = next(r for r in body["rules"] if r["id"] == "CIPHER-RC4")
    assert rule["severity"] == "high"
    assert rule["remediation"]


def test_feature_schema_endpoint(client):
    body = client.get("/api/v1/feature-schema").json()
    assert body["model"] == "IsolationForest"
    assert body["random_seed"] == 20260101
    assert len(body["features"]) >= 20


def test_openapi_schema_is_generated(client):
    schema = client.get("/openapi.json").json()
    assert schema["info"]["title"] == "SecureMailScope API"
    assert "/api/v1/captures" in schema["paths"]
    assert "/api/v1/captures/{capture_id}/report.{fmt}" in schema["paths"]


def test_upload_runs_analysis_end_to_end(analyzed):
    capture, job = analyzed["capture"], analyzed["job"]
    assert job["status"] == "completed"
    assert job["progress"] == 1.0
    assert capture["posture_score"] is not None
    assert capture["session_count"] >= 15
    assert capture["finding_count"] > 0
    assert len(capture["sha256"]) == 64
    assert capture["case_reference"] == "SIH-DEMO-01"


def test_duplicate_upload_is_detected(client, fixture_dir, analyzed):
    response = upload(client, fixture_dir, "mixed_soc_capture")
    assert response.status_code == 201
    assert response.json()["duplicate_of"] == analyzed["capture"]["id"]


def test_rejects_unsupported_extension(client):
    response = client.post(
        "/api/v1/captures",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "unsupported_extension"


def test_rejects_non_capture_content(client):
    response = client.post(
        "/api/v1/captures",
        files={"file": ("fake.pcap", b"NOTAPCAP" + bytes(64), "application/octet-stream")},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "capture_unsupported"


def test_rejects_empty_file(client):
    response = client.post(
        "/api/v1/captures", files={"file": ("empty.pcap", b"", "application/octet-stream")}
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "empty_file"


def test_rejects_oversized_upload(client, monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "max_upload_bytes", 128, raising=False)
    response = client.post(
        "/api/v1/captures",
        files={"file": ("big.pcap", io.BytesIO(bytes(4096)), "application/octet-stream")},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "file_too_large"


def test_path_traversal_in_the_filename_is_neutralised(client, fixture_dir):
    response = upload(
        client, fixture_dir, "smtp_starttls_success", filename="../../../../etc/passwd.pcap"
    )
    assert response.status_code == 201
    stored = response.json()["capture"]["original_filename"]
    assert "/" not in stored and ".." not in stored


def test_corrupt_capture_is_rejected_with_a_clear_error(client, fixture_dir):
    path = fixture_dir / "corrupt_header.pcap"
    response = client.post(
        "/api/v1/captures",
        files={"file": ("corrupt.pcap", path.read_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "capture_unsupported"
    assert error["detail"]


def test_capture_listing_and_lookup(client, analyzed):
    listing = client.get("/api/v1/captures", params={"limit": 10}).json()
    assert listing["total"] >= 1
    assert any(item["id"] == analyzed["capture"]["id"] for item in listing["items"])
    single = client.get(f"/api/v1/captures/{analyzed['capture']['id']}").json()
    assert single["id"] == analyzed["capture"]["id"]


def test_unknown_capture_returns_structured_404(client):
    response = client.get("/api/v1/captures/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_job_status_endpoint(client, analyzed):
    body = client.get(f"/api/v1/jobs/{analyzed['job']['id']}").json()
    assert body["status"] == "completed"
    assert body["backend"] == "inline"


def test_metrics_endpoint(client, analyzed):
    body = client.get(f"/api/v1/captures/{analyzed['capture']['id']}/metrics").json()
    assert body["posture_score"] is not None
    assert body["scoring"]["model_version"]
    assert body["anomaly"]["status"] == "completed"
    assert {e["key"] for e in body["protocol_distribution"]} >= {"smtp", "imap", "pop3"}
    assert any(e["key"] == "cleartext" for e in body["encryption_distribution"])
    assert any(e["key"] == "TLS1.3" for e in body["tls_version_distribution"])
    assert len(body["top_findings"]) <= 10
    assert body["limitations"]


@pytest.mark.parametrize(
    ("params", "check"),
    [
        ({"protocol": "smtp"}, lambda s: s["protocol"] == "smtp"),
        ({"encryption_state": "cleartext"}, lambda s: s["encryption_state"] == "cleartext"),
        ({"server_port": 587}, lambda s: s["server_port"] == 587),
        ({"tls_version": "TLS1.2"}, lambda s: s["negotiated_version"] == "TLS1.2"),
        ({"starttls_state": "upgraded"}, lambda s: s["starttls_state"] == "upgraded"),
        ({"min_severity": "critical"}, lambda s: s["max_severity"] == "critical"),
        ({"anomalous_only": True}, lambda s: s["anomaly_label"] == "anomalous"),
    ],
)
def test_session_filters(client, analyzed, params, check):
    body = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/sessions", params=params
    ).json()
    assert body["total"] >= 1, params
    assert all(check(item) for item in body["items"]), params


def test_session_search_and_sort(client, analyzed):
    capture_id = analyzed["capture"]["id"]
    searched = client.get(
        f"/api/v1/captures/{capture_id}/sessions", params={"search": "198.51.100"}
    ).json()
    assert searched["total"] >= 1
    sorted_desc = client.get(
        f"/api/v1/captures/{capture_id}/sessions",
        params={"sort": "server_port", "order": "desc", "limit": 5},
    ).json()
    ports = [item["server_port"] for item in sorted_desc["items"]]
    assert ports == sorted(ports, reverse=True)


def test_session_detail_includes_evidence(client, analyzed):
    sessions = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/sessions",
        params={"starttls_state": "upgraded", "limit": 1},
    ).json()["items"]
    detail = client.get(f"/api/v1/sessions/{sessions[0]['id']}").json()
    assert detail["handshake"]["negotiated_version"]
    assert detail["handshake"]["field_availability"]
    assert detail["timeline"]
    assert {entry["event"] for entry in detail["timeline"]} >= {
        "starttls_request", "starttls_accepted"
    }
    assert detail["feature"]["schema_version"] == "1.1.0"


def test_tls13_session_detail_reports_the_limitation(client, analyzed):
    sessions = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/sessions",
        params={"tls_version": "TLS1.3"},
    ).json()["items"]
    assert sessions
    detail = client.get(f"/api/v1/sessions/{sessions[0]['id']}").json()
    assert detail["handshake"]["certificate_visibility"] == "requires_keylog"
    assert detail["certificates"] == []


@pytest.mark.parametrize(
    ("params", "check"),
    [
        ({"severity": ["critical"]}, lambda f: f["severity"] == "critical"),
        ({"min_severity": "high"}, lambda f: f["severity"] in ("critical", "high")),
        ({"status": ["suspicious"]}, lambda f: f["status"] == "suspicious"),
        ({"category": "certificate"}, lambda f: f["category"] == "certificate"),
        ({"rule_id": "CIPHER-RC4"}, lambda f: f["rule_id"] == "CIPHER-RC4"),
        ({"protocol": "pop3"}, lambda f: True),
        ({"search": "STARTTLS"}, lambda f: True),
    ],
)
def test_finding_filters(client, analyzed, params, check):
    body = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/findings", params=params
    ).json()
    assert body["total"] >= 1, params
    assert all(check(item) for item in body["items"]), params


def test_findings_are_returned_severity_first(client, analyzed):
    items = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/findings", params={"limit": 500}
    ).json()["items"]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [rank[item["severity"]] for item in items]
    assert ranks == sorted(ranks)


def test_finding_detail_carries_evidence_and_standards(client, analyzed):
    items = client.get(
        f"/api/v1/captures/{analyzed['capture']['id']}/findings",
        params={"rule_id": "AUTH-CLEARTEXT-CREDENTIALS"},
    ).json()["items"]
    assert items
    detail = client.get(f"/api/v1/findings/{items[0]['id']}").json()
    assert detail["evidence"]
    assert detail["standards"]
    assert detail["remediation"]
    assert detail["packet_range"]


def test_reanalyze_creates_a_new_job(client, analyzed):
    response = client.post(f"/api/v1/captures/{analyzed['capture']['id']}/reanalyze")
    assert response.status_code == 200
    assert response.json()["status"] == "completed"
    assert response.json()["id"] != analyzed["job"]["id"]


def test_delete_removes_the_capture_and_its_file(client, fixture_dir):
    from pathlib import Path

    from app.config import get_settings

    created = upload(client, fixture_dir, "pop3_stls_success").json()["capture"]
    path = Path(get_settings().storage_dir) / created["stored_filename"] \
        if "stored_filename" in created else None
    assert client.delete(f"/api/v1/captures/{created['id']}").status_code == 204
    assert client.get(f"/api/v1/captures/{created['id']}").status_code == 404
    if path is not None:
        assert not path.exists()


def test_report_before_analysis_completes_is_a_conflict(client, fixture_dir, monkeypatch):
    from app import models
    from app.db import session_scope

    created = upload(client, fixture_dir, "imap_starttls_success").json()["capture"]
    with session_scope() as db:
        db.get(models.Capture, created["id"]).posture_score = None
    response = client.get(f"/api/v1/captures/{created['id']}/report.json")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "analysis_incomplete"


def test_unsupported_report_format(client, analyzed):
    response = client.get(f"/api/v1/captures/{analyzed['capture']['id']}/report.docx")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "unsupported_format"


def test_timestamps_are_returned_with_an_explicit_utc_offset(client, analyzed):
    """SQLite stores naive datetimes; the API must not leak them offset-less."""
    capture = client.get(f"/api/v1/captures/{analyzed['capture']['id']}").json()
    for field in ("created_at", "capture_started_at", "capture_ended_at", "expires_at"):
        value = capture[field]
        assert value is not None, field
        assert value.endswith("Z") or "+" in value[10:], f"{field} has no timezone: {value}"
    assert capture["capture_started_at"].startswith("2026-01-01T00:00:00")


def test_sqlite_parent_directory_is_created_on_a_fresh_checkout(tmp_path):
    """A clean clone has no var/ directory; SQLite will not create one."""
    from app.db import _create_engine, ensure_sqlite_directory

    nested = tmp_path / "var" / "nested"
    assert not nested.exists()
    _create_engine(f"sqlite+pysqlite:///{nested / 'app.db'}")
    assert nested.is_dir()

    absolute = tmp_path / "abs" / "app.db"
    ensure_sqlite_directory(f"sqlite+pysqlite:///{absolute}")
    assert absolute.parent.is_dir()

    ensure_sqlite_directory("sqlite+pysqlite:///:memory:")
    ensure_sqlite_directory("sqlite://")

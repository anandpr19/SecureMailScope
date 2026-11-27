"""Report generation: consistency across formats and safe escaping."""

from __future__ import annotations

import json

import pytest

pytestmark = pytest.mark.usefixtures("_environment")


@pytest.fixture(scope="module")
def reported(client, fixture_dir):
    path = fixture_dir / "mixed_soc_capture.pcap"
    response = client.post(
        "/api/v1/captures",
        files={"file": ("report-case.pcap", path.read_bytes(), "application/octet-stream")},
        data={"case_reference": "SIH-REPORT-01", "notes": "synthetic demo capture"},
    )
    assert response.status_code == 201, response.text
    capture = response.json()["capture"]
    if response.json()["duplicate_of"]:
        capture = response.json()["capture"]
    return capture["id"]


def _json_report(client, capture_id) -> dict:
    response = client.get(f"/api/v1/captures/{capture_id}/report.json")
    assert response.status_code == 200
    return json.loads(response.content)


def test_json_report_has_every_required_section(client, reported):
    report = _json_report(client, reported)
    for section in (
        "case", "capture", "versions", "executive_summary", "scoring", "inventory",
        "certificates", "findings", "sessions", "anomaly_analysis", "recommendations",
        "limitations",
    ):
        assert section in report, section
    assert report["capture"]["sha256"]
    assert report["versions"]["tool_version"]
    assert report["versions"]["rule_set_version"] == "2026.01.0"
    assert len(report["versions"]["rule_set_content_hash"]) == 64
    assert report["versions"]["feature_schema_version"] == "1.1.0"
    assert report["versions"]["scoring_model_version"] == "1.1.0"
    assert report["limitations"]


def test_executive_summary_is_derived_from_the_data(client, reported):
    report = _json_report(client, reported)
    summary = report["executive_summary"]
    assert summary["sessions_analyzed"] == len(report["sessions"])
    assert summary["findings_total"] == len(report["findings"])
    assert summary["distinct_rules_triggered"] == len({f["rule_id"] for f in report["findings"]})
    assert summary["headline"].endswith(".")


def test_findings_are_prioritised_and_carry_evidence(client, reported):
    report = _json_report(client, reported)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [rank[f["severity"]] for f in report["findings"]]
    assert ranks == sorted(ranks)
    for finding in report["findings"]:
        assert finding["standards"]
        assert finding["remediation"]
        assert finding["rule_version"]


def test_recommendations_are_rule_linked_and_deduplicated(client, reported):
    report = _json_report(client, reported)
    rule_ids = [r["rule_id"] for r in report["recommendations"]]
    assert len(rule_ids) == len(set(rule_ids))
    for recommendation in report["recommendations"]:
        assert recommendation["status"] != "informational"
        assert recommendation["remediation"]


def test_anomaly_section_is_clearly_separated_from_findings(client, reported):
    report = _json_report(client, reported)
    anomaly = report["anomaly_analysis"]
    assert anomaly["status"] == "completed"
    assert "never contribute to the posture score" in anomaly["note"]
    assert anomaly["feature_schema"]
    assert not any("anomal" in f["rule_id"].lower() for f in report["findings"])


def test_all_three_formats_agree(client, reported):
    report = _json_report(client, reported)
    html = client.get(f"/api/v1/captures/{reported}/report.html")
    pdf = client.get(f"/api/v1/captures/{reported}/report.pdf")

    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF-")
    assert len(pdf.content) > 5000

    body = html.text
    assert report["capture"]["sha256"] in body
    assert str(report["executive_summary"]["posture_score"]) in body
    assert report["versions"]["rule_set_version"] in body
    for finding in report["findings"][:5]:
        assert finding["rule_id"] in body


def test_html_report_escapes_packet_derived_text(client, fixture_dir, tmp_path):
    """A hostile banner must render as literal text, never as markup."""
    from pcap_builder import PcapBuilder, TCPFlow

    hostile = b'220 <script>alert("xss")</script> & <img src=x onerror=1> ESMTP\r\n'
    builder = PcapBuilder()
    flow = TCPFlow(
        builder,
        client=("192.0.2.77", 40077),
        server=("198.51.100.77", 25),
        start_time=1767225600.0,
    )
    flow.handshake()
    flow.send("s2c", hostile)
    flow.send("c2s", b"EHLO evil<script>.example.test\r\n")
    flow.send("s2c", b"250-mail\r\n250 STARTTLS\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.teardown()
    path = tmp_path / "hostile.pcap"
    builder.write(path)

    created = client.post(
        "/api/v1/captures",
        files={"file": ("hostile.pcap", path.read_bytes(), "application/octet-stream")},
    ).json()["capture"]

    html = client.get(f"/api/v1/captures/{created['id']}/report.html").text
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert" in html
    assert "onerror=1>" not in html
    assert "Content-Security-Policy" not in html

    headers = client.get(f"/api/v1/captures/{created['id']}/report.html").headers
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"

    pdf = client.get(f"/api/v1/captures/{created['id']}/report.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF-")


def test_report_never_contains_credential_material(client, fixture_dir):
    path = fixture_dir / "pop3_cleartext_auth.pcap"
    created = client.post(
        "/api/v1/captures",
        files={"file": ("creds.pcap", path.read_bytes(), "application/octet-stream")},
    ).json()["capture"]

    for fmt in ("json", "html"):
        body = client.get(f"/api/v1/captures/{created['id']}/report.{fmt}").text
        assert "fixture-password-placeholder" not in body
        assert "[REDACTED]" in body or "cleartext_auth" in body
    pdf = client.get(f"/api/v1/captures/{created['id']}/report.pdf").content
    assert b"fixture-password-placeholder" not in pdf


def test_report_artifacts_are_recorded(client, reported):
    for fmt in ("json", "html", "pdf"):
        client.get(f"/api/v1/captures/{reported}/report.{fmt}")
    artifacts = client.get(f"/api/v1/captures/{reported}/reports").json()
    assert {a["format"] for a in artifacts} == {"json", "html", "pdf"}
    for artifact in artifacts:
        assert artifact["size_bytes"] > 0
        assert len(artifact["sha256"]) == 64


def test_pdf_download_sets_a_safe_filename(client, reported):
    headers = client.get(f"/api/v1/captures/{reported}/report.pdf").headers
    disposition = headers["content-disposition"]
    assert disposition.startswith("attachment;")
    assert "/" not in disposition.split("filename=")[1]


def test_tls13_limitation_is_stated_in_every_format(client, fixture_dir):
    path = fixture_dir / "imaps_tls13.pcap"
    created = client.post(
        "/api/v1/captures",
        files={"file": ("tls13.pcap", path.read_bytes(), "application/octet-stream")},
    ).json()["capture"]
    report = json.loads(client.get(f"/api/v1/captures/{created['id']}/report.json").content)
    assert any("TLS 1.3" in item for item in report["limitations"])
    html = client.get(f"/api/v1/captures/{created['id']}/report.html").text
    assert "TLS 1.3" in html
    pdf = client.get(f"/api/v1/captures/{created['id']}/report.pdf").content
    assert pdf.startswith(b"%PDF-")

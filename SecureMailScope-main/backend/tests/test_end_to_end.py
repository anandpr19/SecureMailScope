"""Whole-pipeline behaviour, determinism and safety invariants."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.analysis.errors import UnsupportedCaptureError
from app.analysis.pipeline import analyze_capture

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_every_fixture_is_analysable_or_cleanly_rejected(
    fixture_dir, ruleset, scoring_model
):
    manifest = json.loads((REPO_ROOT / "fixtures" / "manifest.json").read_text())
    assert len(manifest) >= 20

    rejected = 0
    for name, entry in manifest.items():
        path = REPO_ROOT / "fixtures" / entry["file"]
        assert path.is_file(), name
        try:
            result = analyze_capture(path, ruleset, scoring_model)
        except UnsupportedCaptureError:
            rejected += 1
            continue
        assert 0.0 <= result.score.score <= 100.0
        assert result.score.classification in (
            "minimal", "low", "moderate", "high", "critical"
        )
        assert result.limitations, f"{name} reported no limitations"
        assert result.ruleset_hash == ruleset.content_hash
    assert rejected == 1, "only the corrupt-header fixture should be rejected"


def test_pipeline_is_deterministic(analyze):
    first = analyze("mixed_soc_capture")
    second = analyze("mixed_soc_capture")
    assert first.score.score == second.score.score
    assert [f["rule_id"] for f in first.findings] == [f["rule_id"] for f in second.findings]
    assert [s.features for s in first.sessions] == [s.features for s in second.sessions]


def test_provenance_reaches_every_finding(analyze):
    result = analyze("mixed_soc_capture")
    stream_indices = {s.session.stream_index for s in result.sessions}
    for finding in result.findings:
        assert finding["stream_index"] in stream_indices
        start, end = finding["packet_range"]
        assert start is not None and end is not None and start <= end
        assert finding["evidence"]["_matched_conditions"]


def test_all_three_email_protocols_are_detected_in_one_capture(analyze):
    result = analyze("mixed_soc_capture")
    protocols = {s.facts["session"]["protocol"] for s in result.sessions}
    assert {"smtp", "imap", "pop3"} <= protocols
    behavioural = [
        s for s in result.sessions
        if s.facts["session"]["protocol_evidence"] in ("payload", "port+payload")
    ]
    assert len(behavioural) >= 12


def test_capture_limitations_are_specific(analyze):
    result = analyze("mixed_soc_capture")
    text = " ".join(result.limitations)
    assert "Passive analysis only" in text
    assert "No trust anchors are bundled" in text
    assert "TLS 1.3" in text
    assert "gaps in the reconstructed byte stream" in text


def test_truncated_capture_is_analysed_and_flagged(analyze):
    result = analyze("malformed_truncated")
    assert result.metadata.truncated is True
    assert any("truncated" in item for item in result.limitations)
    assert result.sessions


def test_packet_limit_is_honoured(analyze):
    result = analyze("mixed_soc_capture", max_packets=25)
    assert result.metadata.limit_reached is True
    assert any("packet limit was reached" in item for item in result.limitations)


def test_no_finding_claims_an_attack(analyze):
    result = analyze("mixed_soc_capture")
    for finding in result.findings:
        text = f"{finding['title']} {finding['description']}".lower()
        assert "attack detected" not in text
        assert "you have been hacked" not in text


def test_stored_text_carries_no_control_characters(analyze):
    result = analyze("mixed_soc_capture")
    for session in result.sessions:
        banner = session.protocol.server_banner or ""
        assert "\x00" not in banner and "\r" not in banner and "\n" not in banner
        for entry in session.protocol.timeline:
            assert "\x00" not in entry.detail


def test_analysis_makes_no_network_calls(analyze, monkeypatch):
    """A hard guarantee, enforced by breaking the socket layer during analysis."""
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("analysis attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    result = analyze("mixed_soc_capture")
    assert result.findings


def test_no_message_bodies_are_retained(analyze):
    """Only protocol control lines are kept; DATA payload is never stored."""
    result = analyze("smtp_starttls_offered_unused")
    session = result.sessions[0]
    stored = json.dumps(
        {
            "banner": session.protocol.server_banner,
            "capabilities": session.protocol.capabilities,
            "timeline": [e.as_dict() for e in session.protocol.timeline],
            "notes": session.protocol.notes,
        }
    )
    assert "Subject: fixture" not in stored


@pytest.mark.parametrize(
    ("fixture", "expected_state"),
    [
        ("smtp_starttls_success", "starttls_upgraded"),
        ("smtps_implicit_tls_strong", "implicit_tls"),
        ("smtp_starttls_offered_unused", "cleartext"),
        ("smtp_starttls_rejected", "starttls_failed_cleartext"),
        ("smtp_handshake_failure", "tls_handshake_failed"),
        ("smtp_sslv2_hello", "tls_handshake_failed"),
    ],
)
def test_encryption_state_reflects_the_true_outcome(analyze, fixture, expected_state):
    result = analyze(fixture)
    assert result.sessions[0].facts["session"]["encryption_state"] == expected_state

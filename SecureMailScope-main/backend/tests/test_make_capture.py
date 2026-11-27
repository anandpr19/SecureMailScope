"""The custom-capture builder must produce what it claims.

`scripts/make_capture.py` prints the rules it expects SecureMailScope to
report. If the generator and the analyser ever disagree, the tool teaches the
wrong thing — so every advertised combination is checked here.
"""

from __future__ import annotations

import argparse

import make_capture as mc
import pytest

from app.analysis.pipeline import analyze_capture


def _args(**overrides) -> argparse.Namespace:
    defaults = {
        "protocol": "smtp",
        "encryption": "starttls",
        "tls_version": "TLS1.2",
        "cipher": "strong",
        "cert": "good",
        "auth": "none",
        "starttls_offered": False,
        "reject_upgrade": False,
        "port": None,
    }
    defaults.update(overrides)
    namespace = argparse.Namespace(**defaults)
    if namespace.cipher == "anon":
        namespace.cert = "none"
    if namespace.port is None:
        namespace.port = mc.DEFAULT_PORTS[(namespace.protocol, namespace.encryption)]
    return namespace


def _run(tmp_path, ruleset, scoring_model, **overrides):
    args = _args(**overrides)
    builder, expected = mc.build(args)
    path = tmp_path / "custom.pcap"
    builder.write(path)
    result = analyze_capture(path, ruleset, scoring_model)
    return expected, result


CASES = [
    pytest.param({"protocol": "pop3", "encryption": "none", "auth": "cleartext"}, id="pop3-cleartext"),
    pytest.param({"protocol": "imap", "encryption": "none", "auth": "cleartext"}, id="imap-cleartext"),
    pytest.param({"protocol": "smtp", "encryption": "none", "auth": "cleartext"}, id="smtp-cleartext"),
    pytest.param({"encryption": "none", "starttls_offered": True}, id="offered-unused"),
    pytest.param({"encryption": "starttls", "reject_upgrade": True, "auth": "cleartext"}, id="rejected"),
    pytest.param({"cipher": "rc4", "cert": "weak"}, id="rc4-weak-cert"),
    pytest.param({"cipher": "3des", "tls_version": "SSL3.0"}, id="sslv3-3des"),
    pytest.param({"cipher": "anon"}, id="anonymous"),
    pytest.param({"cipher": "export"}, id="export-grade"),
    pytest.param({"cipher": "aes-cbc", "tls_version": "TLS1.0"}, id="tls10-no-pfs"),
    pytest.param({"encryption": "implicit", "cert": "expired"}, id="expired-cert"),
    pytest.param({"cert": "mismatch"}, id="hostname-mismatch"),
    pytest.param({"cert": "incomplete-chain"}, id="incomplete-chain"),
    pytest.param({"encryption": "implicit", "tls_version": "TLS1.3"}, id="tls13"),
]


@pytest.mark.parametrize("overrides", CASES)
def test_generated_capture_produces_the_advertised_findings(
    tmp_path, ruleset, scoring_model, overrides
):
    expected, result = _run(tmp_path, ruleset, scoring_model, **overrides)
    assert expected, "the builder should predict at least one finding"
    found = {finding["rule_id"] for finding in result.findings}
    missing = {rule_id for rule_id, _ in expected} - found
    assert not missing, f"advertised but not detected: {sorted(missing)}"


@pytest.mark.parametrize("protocol", ["smtp", "imap", "pop3"])
def test_upgrade_advertisement_is_internally_consistent(
    tmp_path, ruleset, scoring_model, protocol
):
    """Greeting and capability response must agree about STARTTLS."""
    _, offered = _run(
        tmp_path, ruleset, scoring_model,
        protocol=protocol, encryption="none", starttls_offered=True,
    )
    assert offered.sessions[0].protocol.starttls_offered is True
    assert "STARTTLS-OFFERED-NOT-USED" in {f["rule_id"] for f in offered.findings}

    _, silent = _run(tmp_path, ruleset, scoring_model, protocol=protocol, encryption="none")
    assert silent.sessions[0].protocol.starttls_offered is False
    assert "STARTTLS-NOT-OFFERED" in {f["rule_id"] for f in silent.findings}


@pytest.mark.parametrize("protocol", ["smtp", "imap", "pop3"])
def test_every_protocol_is_identified_from_behaviour(
    tmp_path, ruleset, scoring_model, protocol
):
    _, result = _run(tmp_path, ruleset, scoring_model, protocol=protocol, encryption="none")
    session = result.sessions[0].facts["session"]
    assert session["protocol"] == protocol
    assert session["protocol_evidence"] in ("payload", "port+payload")


def test_a_healthy_configuration_scores_full_marks(tmp_path, ruleset, scoring_model):
    _, result = _run(tmp_path, ruleset, scoring_model, encryption="starttls", cert="good")
    confirmed = [
        f for f in result.findings
        if f["status"] == "confirmed" and f["severity"] in ("critical", "high")
    ]
    assert confirmed == [], [f["rule_id"] for f in confirmed]
    assert result.score.score == 100.0


def test_credentials_are_redacted_from_generated_captures(tmp_path, ruleset, scoring_model):
    for protocol in ("smtp", "imap", "pop3"):
        _, result = _run(
            tmp_path, ruleset, scoring_model,
            protocol=protocol, encryption="none", auth="cleartext",
        )
        session = result.sessions[0].protocol
        blob = " ".join(entry.detail for entry in session.timeline)
        assert "demo-placeholder" not in blob
        assert session.cleartext_auth_observed is True

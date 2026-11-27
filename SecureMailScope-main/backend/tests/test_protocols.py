"""Protocol identification and STARTTLS/STLS state machines."""

from __future__ import annotations

import pytest

from app.analysis.pcap_reader import read_tcp_packets
from app.analysis.protocols.detector import identify_and_analyze
from app.analysis.protocols.imap import _extract_capabilities
from app.analysis.tcp_reassembly import reassemble


@pytest.fixture
def protocol(fixture_dir):
    def _run(name: str):
        packets, _ = read_tcp_packets(fixture_dir / f"{name}.pcap")
        sessions, _ = reassemble(packets)
        return identify_and_analyze(sessions[0])

    return _run


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("smtp_starttls_success", "smtp"),
        ("imap_starttls_success", "imap"),
        ("pop3_stls_success", "pop3"),
        ("pop3_cleartext_auth", "pop3"),
        ("imap_cleartext_login", "imap"),
    ],
)
def test_protocol_identified_from_behaviour(protocol, fixture, expected):
    result = protocol(fixture)
    assert result.protocol == expected
    assert result.evidence in ("payload", "port+payload")
    assert result.confidence >= 0.45


def test_identification_does_not_depend_on_the_port(protocol):
    """SMTP on 10025 - a port with no registered meaning - is still SMTP."""
    result = protocol("smtp_nonstandard_port")
    assert result.protocol == "smtp"
    assert result.evidence == "payload"
    assert result.indicators["protocol_scores"]["smtp"] > result.indicators["protocol_scores"]["imap"]
    assert any("non-standard port 10025" in note for note in result.notes)


def test_non_email_traffic_is_not_claimed_as_email(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "mixed_soc_capture.pcap")
    sessions, _ = reassemble(packets)
    http = [s for s in sessions if s.server_port == 80]
    assert http, "the mixed capture should contain the HTTP decoy"
    assert identify_and_analyze(http[0]).protocol == "unknown"


def test_implicit_tls_is_attributed_by_port_and_says_so(protocol):
    result = protocol("smtps_implicit_tls_strong")
    assert result.protocol == "smtp"
    assert result.evidence == "port_only_encrypted"
    assert result.encryption_state == "implicit_tls"
    assert result.starttls_state == "not_applicable"
    assert any("no cleartext behaviour is observable" in n for n in result.notes)


@pytest.mark.parametrize(
    "fixture", ["smtp_starttls_success", "imap_starttls_success", "pop3_stls_success"]
)
def test_successful_upgrade_is_reconstructed(protocol, fixture):
    result = protocol(fixture)
    assert result.starttls_offered is True
    assert result.starttls_requested is True
    assert result.starttls_accepted is True
    assert result.starttls_state == "upgraded"
    assert result.encryption_state == "starttls_upgraded"
    assert result.cleartext_auth_observed is False
    events = [entry.event for entry in result.timeline]
    assert "starttls_request" in events
    assert "starttls_accepted" in events


def test_offered_but_unused_upgrade(protocol):
    result = protocol("smtp_starttls_offered_unused")
    assert result.starttls_offered is True
    assert result.starttls_requested is False
    assert result.starttls_state == "offered_not_used"
    assert result.encryption_state == "cleartext"
    assert result.cleartext_transaction_observed is True


def test_rejected_upgrade(protocol):
    result = protocol("smtp_starttls_rejected")
    assert result.starttls_requested is True
    assert result.starttls_accepted is False
    assert result.starttls_state == "requested_rejected"
    assert result.encryption_state == "starttls_failed_cleartext"
    assert result.indicators["starttls_rejection_code"] == "454"
    assert result.cleartext_auth_observed is True


def test_no_upgrade_offered(protocol):
    result = protocol("pop3_cleartext_auth")
    assert result.starttls_offered is False
    assert result.starttls_state == "not_offered"
    assert result.cleartext_auth_observed is True
    assert "PASS" in result.indicators["cleartext_auth_mechanisms"]


def test_stripping_signature_is_detected(protocol):
    result = protocol("smtp_starttls_stripped")
    blanked = result.indicators.get("starttls_capability_blanked")
    assert blanked == ["XXXXXXXX"]
    assert result.starttls_offered is False
    assert any("stripping signature" in note for note in result.notes)


def test_credentials_are_redacted_in_the_timeline(protocol):
    for fixture in ("pop3_cleartext_auth", "smtp_starttls_stripped", "imap_cleartext_login"):
        result = protocol(fixture)
        blob = " ".join(entry.detail for entry in result.timeline) + " ".join(result.notes)
        assert "fixture-password-placeholder" not in blob
        assert "Zml4dHVyZS1wYXNzd29yZC1wbGFjZWhvbGRlcg==" not in blob
        assert result.server_banner is not None


def test_imap_tagged_response_must_match_the_request_tag(protocol):
    result = protocol("imap_starttls_success")
    assert result.indicators["starttls_tag"] == "a002"
    assert result.indicators["upgrade_transition"] == "imap_tagged_ok"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready", ["IMAP4rev1", "STARTTLS"]),
        ("* CAPABILITY IMAP4rev1 STARTTLS", ["IMAP4rev1", "STARTTLS"]),
        ("a001 OK CAPABILITY completed", None),
        ("* OK server ready", None),
    ],
)
def test_imap_capability_extraction(line, expected):
    assert _extract_capabilities(line) == expected


def test_upgrade_survives_pathological_tcp_delivery(protocol):
    result = protocol("tcp_edge_cases")
    assert result.protocol == "smtp"
    assert result.starttls_state == "upgraded"
    assert result.starttls_offered is True


def test_tls_records_are_located_after_the_upgrade_point(protocol):
    result = protocol("smtp_starttls_success")
    assert result.tls_start_c2s is not None
    assert result.expected_tls_start_c2s is not None
    assert result.tls_start_c2s >= result.expected_tls_start_c2s
    assert result.tls_start_source == "tls_record_header"


def test_smtp_command_results_are_not_recorded_as_capabilities(protocol):
    """A later '250 2.1.0 Ok' answers MAIL FROM, not EHLO."""
    result = protocol("smtp_starttls_offered_unused")
    assert "STARTTLS" in result.capabilities
    assert "SIZE 52428800" in result.capabilities
    for capability in result.capabilities:
        assert not capability.startswith(("2.1.0", "2.1.5", "2.0.0")), capability
    capability_events = [e for e in result.timeline if e.event == "capabilities"]
    assert len(capability_events) == 1, [e.detail for e in capability_events]
    assert "STARTTLS" in capability_events[0].detail


def test_smtp_capability_block_resets_on_a_second_ehlo(protocol):
    """A post-upgrade EHLO replaces the capability list rather than appending."""
    result = protocol("smtp_starttls_success")
    assert result.capabilities.count("STARTTLS") == 1


def test_line_merge_preserves_stream_order_within_a_direction(fixture_dir):
    """Out-of-order arrival must not reorder a direction's own bytes.

    The capability block in this fixture is emitted on the wire as
    [SIZE, PIPELINING, Hello, STARTTLS, PIPELINING] but occupies stream order
    Hello, SIZE, STARTTLS, PIPELINING. Sorting by arrival time would place the
    terminating "250 PIPELINING" before "250-STARTTLS" and lose the offer.
    """
    from app.analysis.pcap_reader import read_tcp_packets
    from app.analysis.protocols.lines import extract_lines
    from app.analysis.tcp_reassembly import reassemble

    packets, _ = read_tcp_packets(fixture_dir / "tcp_edge_cases.pcap")
    session = reassemble(packets)[0][0]
    server_lines = [e for e in extract_lines(session) if e.direction == "s2c"]
    offsets = [e.offset for e in server_lines]
    assert offsets == sorted(offsets), "server lines are out of stream order"
    texts = [e.text for e in server_lines]
    assert texts.index("250-STARTTLS") < texts.index("250 PIPELINING")

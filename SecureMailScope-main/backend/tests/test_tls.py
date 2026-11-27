"""TLS record, handshake and cipher-suite analysis."""

from __future__ import annotations

import pytest

from app.analysis.tls.constants import cipher_suite_info, version_name, version_rank
from app.analysis.tls.handshake import analyze_handshake
from app.analysis.tls.records import (
    looks_like_sslv2_client_hello,
    looks_like_tls,
    parse_records,
)


@pytest.fixture
def handshake(first_session):
    def _run(name: str):
        result = first_session(name)
        assert result.handshake is not None, f"{name} produced no TLS handshake"
        return result.handshake

    return _run


@pytest.mark.parametrize(
    ("cipher_id", "name", "checks"),
    [
        (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
         {"forward_secrecy": "yes", "aead": True, "weak_cipher": False}),
        (0x0004, "TLS_RSA_WITH_RC4_128_MD5",
         {"forward_secrecy": "no", "weak_cipher": True, "weak_mac": True}),
        (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
         {"weak_cipher": True, "forward_secrecy": "no"}),
        (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
         {"export_grade": True, "weak_cipher": True}),
        (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA",
         {"anonymous": True, "authentication": "anon"}),
        (0x003B, "TLS_RSA_WITH_NULL_SHA256", {"null_encryption": True, "weak_cipher": True}),
        (0x1301, "TLS_AES_128_GCM_SHA256",
         {"tls13": True, "aead": True, "forward_secrecy": "yes"}),
        (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA",
         {"weak_cipher": False, "weak_mac": True, "forward_secrecy": "no"}),
        (0x00FF, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", {"is_scsv": True}),
    ],
)
def test_cipher_suite_semantics(cipher_id, name, checks):
    info = cipher_suite_info(cipher_id)
    assert info.name == name
    for attribute, expected in checks.items():
        assert getattr(info, attribute) == expected, attribute


def test_unknown_cipher_is_marked_unknown_not_guessed():
    info = cipher_suite_info(0xABCD)
    assert info.known is False
    assert info.key_exchange == "unknown"
    assert info.forward_secrecy == "unknown"


def test_version_helpers():
    assert version_name(0x0303) == "TLS1.2"
    assert version_name(0x0A0A) == "GREASE"
    assert version_rank("TLS1.3") > version_rank("TLS1.2") > version_rank("SSL3.0")


def test_record_detection_rejects_arbitrary_bytes():
    assert looks_like_tls(b"\x16\x03\x01\x00\x50" + bytes(80)) is True
    assert looks_like_tls(b"220 mail.example.test ESMTP\r\n") is False
    assert looks_like_tls(b"\x16") is False


def test_truncated_record_is_reported_not_guessed():
    scan = parse_records(b"\x16\x03\x03\x01\x00" + bytes(20))
    assert scan.status == "truncated"
    assert scan.records[0].complete is False


def test_malformed_record_stops_the_walk():
    good = b"\x16\x03\x03\x00\x04" + bytes(4)
    scan = parse_records(good + b"\x99\x99\x99\x99\x99")
    assert scan.status == "malformed"
    assert len(scan.records) == 1


def test_sslv2_client_hello_is_recognised():
    from tls_builder import sslv2_client_hello

    payload = sslv2_client_hello([0x010080, 0x020080])
    assert looks_like_sslv2_client_hello(payload) is True
    scan = parse_records(payload)
    assert scan.sslv2_client_hello is True


def test_strong_handshake_fields(handshake):
    result = handshake("smtp_starttls_success")
    assert result.negotiated_version == "TLS1.2"
    assert result.negotiated_cipher_suite == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    assert result.key_exchange == "ECDHE"
    assert result.authentication == "RSA"
    assert result.forward_secrecy == "yes"
    assert result.sni == "mail.example.test"
    assert result.supported_groups[:2] == ["x25519", "secp256r1"]
    assert "rsa_pss_rsae_sha256" in result.signature_algorithms
    assert result.handshake_complete is True
    assert result.certificate_visibility == "observable"
    assert result.field_availability["negotiated_cipher_suite"] == "observable"


def test_tls13_certificate_is_reported_as_requiring_key_material(handshake):
    result = handshake("imaps_tls13")
    assert result.negotiated_version == "TLS1.3"
    assert result.version_source == "server_hello.supported_versions"
    assert result.certificate_der == []
    assert result.certificate_visibility == "requires_keylog"
    assert result.field_availability["certificates"] == "requires_keylog"
    assert result.field_availability["peer_signature_algorithm"] == "requires_keylog"
    assert any("not passively observable" in note for note in result.parse_notes)
    assert result.negotiated_group == "x25519"


def test_deprecated_version_is_read_from_the_wire(handshake):
    result = handshake("imap_deprecated_tls10")
    assert result.negotiated_version == "TLS1.0"
    assert result.version_source == "server_hello.legacy_version"
    assert result.forward_secrecy == "no"


def test_sslv3_and_weak_suite(handshake):
    result = handshake("pop3_sslv3_3des")
    assert result.negotiated_version == "SSL3.0"
    assert result.negotiated_cipher_suite == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"


def test_anonymous_suite_yields_no_certificate(handshake):
    result = handshake("imap_anon_cipher_ipv6")
    assert result.negotiated_cipher_info.anonymous is True
    assert result.certificate_der == []
    assert result.certificate_visibility == "inconclusive"
    assert any("no Certificate message was captured" in n for n in result.parse_notes)


def test_fatal_alert_is_captured(handshake):
    result = handshake("smtp_handshake_failure")
    assert [(a.level, a.description) for a in result.alerts] == [("fatal", "handshake_failure")]
    assert result.handshake_complete is False
    assert result.negotiated_version is None
    assert result.field_availability["negotiated_version"] == "inconclusive"


def test_sslv2_hello_offers_only_ssl2(handshake):
    result = handshake("smtp_sslv2_hello")
    assert result.sslv2_client_hello is True
    assert result.offered_versions == ["SSL2.0"]
    assert ("fatal", "protocol_version") in [(a.level, a.description) for a in result.alerts]


def test_downgrade_note_when_server_picks_lower_version():
    from tls_builder import (
        VERSIONS,  # noqa: F401
        client_hello,
        ext_client_supported_versions,
        ext_renegotiation_info,
        record,
        server_hello,
    )

    hello = record(22, "TLS1.0", client_hello(
        legacy_version="TLS1.2",
        cipher_ids=[0xC030],
        extensions=[ext_client_supported_versions(["TLS1.3", "TLS1.2"]), ext_renegotiation_info()],
    ))
    reply = record(22, "TLS1.0", server_hello(
        legacy_version="TLS1.0", cipher_id=0x002F, extensions=[ext_renegotiation_info()]
    ))
    result = analyze_handshake(hello, reply)
    assert result.negotiated_version == "TLS1.0"
    assert any("while the client offered up to TLS1.3" in n for n in result.parse_notes)


def test_empty_input_produces_no_false_handshake():
    result = analyze_handshake(b"", b"")
    assert result.client_hello_seen is False
    assert result.certificate_visibility == "unavailable"
    assert result.negotiated_version is None


def test_encrypted_records_after_changecipherspec_are_not_parsed(handshake):
    """A healthy handshake must not be reported as truncated.

    Everything after ChangeCipherSpec is encrypted — including the Finished
    message, which arrives in a handshake-type record. Feeding those ciphertext
    bytes to the plaintext parser used to emit "ends mid-message" on every
    successful TLS 1.2 session.
    """
    result = handshake("smtp_starttls_success")
    assert result.handshake_complete is True
    assert not any("mid-message" in note for note in result.parse_notes), result.parse_notes


def test_negotiated_group_is_read_from_server_key_exchange(handshake):
    """On TLS 1.2 the ECDHE curve is in the clear, so it is observable."""
    result = handshake("smtp_starttls_success")
    assert result.negotiated_version == "TLS1.2"
    assert result.negotiated_group == "x25519"
    assert result.field_availability["negotiated_group"] == "observable"


def test_non_ecdhe_handshake_reports_no_group(handshake):
    """A static-RSA suite has no ServerKeyExchange curve to read."""
    result = handshake("imap_deprecated_tls10")
    assert result.key_exchange == "RSA"
    assert result.negotiated_group is None
    assert result.field_availability["negotiated_group"] == "unavailable"


def test_tls13_group_still_comes_from_key_share(handshake):
    result = handshake("imaps_tls13")
    assert result.negotiated_version == "TLS1.3"
    assert result.negotiated_group == "x25519"
    assert result.field_availability["negotiated_group"] == "observable"

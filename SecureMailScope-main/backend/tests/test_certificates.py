"""X.509 extraction and structural assessment."""

from __future__ import annotations

import datetime

import pytest
from cert_factory import EXPIRED_FROM, EXPIRED_TO, VALID_FROM, VALID_TO, build_certificate

from app.analysis.tls.certificates import analyze_chain, parse_certificate

UTC = datetime.UTC
NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def leaf(first_session):
    def _run(name: str):
        result = first_session(name)
        assert result.certificates, f"{name} produced no certificate"
        return result.certificates[0]

    return _run


def test_strong_certificate_fields(leaf):
    cert = leaf("smtp_starttls_success")
    assert cert.parse_status == "parsed"
    assert cert.subject_common_name == "mail.example.test"
    assert cert.public_key_algorithm == "ECDSA"
    assert cert.public_key_size == 256
    assert cert.public_key_curve == "secp256r1"
    assert cert.signature_hash == "sha256"
    assert "mail.example.test" in cert.san_dns
    assert cert.basic_constraints_ca is False
    assert "digital_signature" in cert.key_usage
    assert "serverAuth" in cert.extended_key_usage
    assert cert.is_expired is False
    assert cert.hostname_match == "match"
    assert cert.serial_number and cert.sha256_fingerprint
    assert len(cert.sha256_fingerprint) == 64


def test_chain_is_verified_structurally_but_never_declared_trusted(first_session):
    certificates = first_session("smtp_starttls_success").certificates
    assert len(certificates) == 2
    assert certificates[0].chain_status == "chain_consistent_untrusted"
    assert certificates[1].chain_status == "self_signed"
    assert any("no trust anchor is bundled" in n for n in certificates[0].chain_notes)
    assert all(c.chain_status != "trusted" for c in certificates)


def test_expired_certificate(leaf):
    cert = leaf("smtps_expired_certificate")
    assert cert.is_expired is True
    assert cert.days_until_expiry < 0
    assert cert.self_signed is True
    assert cert.chain_status == "self_signed"


def test_not_yet_valid_certificate(leaf):
    cert = leaf("smtps_not_yet_valid_certificate")
    assert cert.is_not_yet_valid is True
    assert cert.is_expired is False


def test_weak_key_and_signature(leaf):
    cert = leaf("smtp_weak_rc4_1024")
    assert cert.public_key_algorithm == "RSA"
    assert cert.public_key_size == 1024
    assert cert.signature_hash == "sha1"
    assert cert.signature_algorithm == "sha1WithRSAEncryption"


def test_hostname_mismatch(leaf):
    cert = leaf("imaps_hostname_mismatch")
    assert cert.expected_hostname == "imap.example.test"
    assert cert.hostname_match == "mismatch"
    assert "other.example.test" in cert.san_dns


def test_incomplete_chain_is_labelled_incomplete_not_untrusted(leaf):
    cert = leaf("smtps_broken_chain")
    assert cert.self_signed is False
    assert cert.chain_status == "incomplete"
    assert any("trust cannot be established" in n for n in cert.chain_notes)


def test_wildcard_matching_rules():
    der = build_certificate(
        common_name="wild.example.test",
        san_dns=["*.example.test"],
        key_kind="ec256",
        not_before=VALID_FROM,
        not_after=VALID_TO,
        serial=0x9001,
    )
    assert analyze_chain([der], expected_hostname="mail.example.test", now=NOW)[0].hostname_match == "match"
    assert analyze_chain([der], expected_hostname="a.b.example.test", now=NOW)[0].hostname_match == "mismatch"
    assert analyze_chain([der], expected_hostname="example.test", now=NOW)[0].hostname_match == "mismatch"


def test_cn_fallback_is_flagged_as_deprecated():
    der = build_certificate(
        common_name="nosan.example.test",
        san_dns=None,
        include_san=False,
        key_kind="ec256",
        not_before=VALID_FROM,
        not_after=VALID_TO,
        serial=0x9002,
    )
    result = analyze_chain([der], expected_hostname="nosan.example.test", now=NOW)[0]
    assert result.hostname_match == "match"
    assert result.san_dns == []
    assert any("RFC 6125" in note for note in result.chain_notes)


def test_hostname_is_unavailable_without_sni():
    der = build_certificate(
        common_name="any.example.test",
        san_dns=["any.example.test"],
        key_kind="ec256",
        not_before=VALID_FROM,
        not_after=VALID_TO,
        serial=0x9003,
    )
    assert analyze_chain([der], expected_hostname=None, now=NOW)[0].hostname_match == "unavailable"


def test_unparsable_certificate_is_reported_not_crashed():
    result = parse_certificate(b"\x30\x82\xff\xffnot-a-certificate", 0, now=NOW)
    assert result.parse_status == "unparsable"
    assert result.parse_error
    chain = analyze_chain([b"garbage"], expected_hostname="x.example.test", now=NOW)
    assert chain[0].chain_status == "unparsable"


def test_validity_evaluation_uses_the_supplied_clock():
    der = build_certificate(
        common_name="old.example.test",
        san_dns=["old.example.test"],
        key_kind="ec256",
        not_before=EXPIRED_FROM,
        not_after=EXPIRED_TO,
        serial=0x9004,
    )
    past = datetime.datetime(2018, 6, 1, tzinfo=UTC)
    assert analyze_chain([der], now=past)[0].is_expired is False
    assert analyze_chain([der], now=NOW)[0].is_expired is True


def test_broken_chain_dn_mismatch_is_detected():
    root = build_certificate(
        common_name="Root A",
        key_kind="ec256-ca",
        not_before=VALID_FROM,
        not_after=VALID_TO,
        serial=0x9101,
        is_ca=True,
    )
    orphan = build_certificate(
        common_name="orphan.example.test",
        san_dns=["orphan.example.test"],
        key_kind="ec256",
        issuer_common_name="A Different CA",
        issuer_key_kind="ec256-ca",
        not_before=VALID_FROM,
        not_after=VALID_TO,
        serial=0x9102,
    )
    chain = analyze_chain([orphan, root], expected_hostname="orphan.example.test", now=NOW)
    assert chain[0].chain_status == "broken"
    assert any("does not match the subject DN" in n for n in chain[0].chain_notes)

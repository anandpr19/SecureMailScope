"""Documented feature schema for unsupervised session analysis.

Design constraints:

* Every feature is derived from *observed* protocol state, never from rule
  output. Feeding findings back in would make the detector a restatement of
  the rules instead of an independent signal.
* Every feature is numeric, bounded and has a stated direction, so a deviation
  can be explained to an analyst in one sentence.
* The schema is versioned. Changing, adding or reordering a feature requires a
  version bump, and stored vectors record the version they were built under.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

FEATURE_SCHEMA_VERSION = "1.1.0"

_ENCRYPTION_RANK = {
    "cleartext": 0.0,
    "starttls_failed_cleartext": 0.15,
    "unknown": 0.4,
    "tls_handshake_failed": 0.2,
    "tls_handshake_incomplete": 0.45,
    "tls_without_negotiation": 0.5,
    "starttls_upgraded": 0.9,
    "implicit_tls": 1.0,
}
_VERSION_RANK = {
    "SSL2.0": 0.0,
    "SSL3.0": 0.15,
    "TLS1.0": 0.35,
    "TLS1.1": 0.5,
    "TLS1.2": 0.85,
    "TLS1.3": 1.0,
}
_HOSTNAME_RANK = {"match": 1.0, "inconclusive": 0.5, "unavailable": 0.5, "mismatch": 0.0}
_PROTOCOL_RANK = {"smtp": 0.25, "imap": 0.5, "pop3": 0.75, "unknown": 0.0}


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    name: str
    description: str
    direction: str


FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    FeatureSpec(
        "encryption_state",
        "How well the channel ended up protected (0 cleartext, 1 implicit TLS)",
        "higher_is_safer",
    ),
    FeatureSpec(
        "tls_version_rank",
        "Negotiated protocol version, normalised (0 SSL2, 1 TLS1.3)",
        "higher_is_safer",
    ),
    FeatureSpec(
        "cipher_strength",
        "Composite strength of the negotiated suite",
        "higher_is_safer",
    ),
    FeatureSpec(
        "forward_secrecy",
        "1 when the key exchange is ephemeral",
        "higher_is_safer",
    ),
    FeatureSpec(
        "aead_cipher",
        "1 when the record layer uses an AEAD mode",
        "higher_is_safer",
    ),
    FeatureSpec(
        "weak_offer_ratio",
        "Fraction of offered suites that are obsolete",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "offered_cipher_count",
        "Number of suites advertised, log-scaled",
        "descriptive",
    ),
    FeatureSpec(
        "cleartext_auth",
        "1 when authentication happened before encryption",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "cleartext_transaction",
        "1 when mail commands ran unencrypted",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "starttls_offered",
        "1 when the server advertised an upgrade",
        "higher_is_safer",
    ),
    FeatureSpec(
        "starttls_completed",
        "1 when an upgrade was requested and succeeded",
        "higher_is_safer",
    ),
    FeatureSpec(
        "certificate_observable",
        "1 when a certificate could be inspected",
        "descriptive",
    ),
    FeatureSpec(
        "certificate_key_strength",
        "Leaf key size normalised against a 4096-bit ceiling",
        "higher_is_safer",
    ),
    FeatureSpec(
        "certificate_weak_signature",
        "1 when the leaf uses MD5/SHA-1",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "certificate_expired",
        "1 when the leaf is outside its validity window",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "certificate_self_signed",
        "1 when the leaf is self-signed",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "hostname_match",
        "1 match, 0.5 undeterminable, 0 mismatch",
        "higher_is_safer",
    ),
    FeatureSpec(
        "handshake_complete",
        "1 when the TLS handshake finished",
        "higher_is_safer",
    ),
    FeatureSpec(
        "fatal_alert",
        "1 when a fatal alert ended the handshake",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "gap_ratio",
        "Missing bytes as a fraction of observed bytes",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "retransmission_ratio",
        "Retransmitted segments per packet",
        "higher_is_riskier",
    ),
    FeatureSpec(
        "duration_log",
        "log1p of session duration in seconds",
        "descriptive",
    ),
    FeatureSpec(
        "bytes_log",
        "log1p of total reconstructed bytes",
        "descriptive",
    ),
    FeatureSpec(
        "packet_count_log",
        "log1p of packets in the session",
        "descriptive",
    ),
    FeatureSpec(
        "port_class",
        "0 implicit-TLS port, 0.5 upgrade-capable port, 1 other",
        "descriptive",
    ),
    FeatureSpec(
        "protocol_class",
        "Categorical code for the identified protocol",
        "descriptive",
    ),
    FeatureSpec(
        "protocol_confidence",
        "Confidence of the protocol identification",
        "descriptive",
    ),
)
FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)

_IMPLICIT_PORTS = {465, 993, 995}
_UPGRADE_PORTS = {25, 110, 143, 587, 2525}


def _cipher_strength(tls: dict) -> float:
    """Composite in [0, 1] built only from observed suite properties."""
    if not tls.get("negotiated_cipher_suite"):
        return 0.5
    value = 1.0
    if tls.get("cipher_null_encryption"):
        value -= 0.6
    if tls.get("cipher_anonymous"):
        value -= 0.3
    if tls.get("cipher_export_grade"):
        value -= 0.3
    if tls.get("cipher_weak"):
        value -= 0.25
    if tls.get("cipher_weak_mac"):
        value -= 0.15
    if not tls.get("cipher_aead"):
        value -= 0.1
    if tls.get("forward_secrecy") == "no":
        value -= 0.15
    return max(0.0, min(1.0, value))


def build_feature_vector(facts: dict) -> dict[str, float]:
    """Map one session's facts onto the versioned feature schema."""
    session = facts.get("session", {})
    tls = facts.get("tls", {})
    certificate = facts.get("certificate", {})
    leaf = certificate.get("leaf", {}) if certificate.get("present") else {}

    offered = tls.get("offered_cipher_names") or []
    weak_offered = tls.get("offered_weak_ciphers") or []
    total_bytes = (
        session.get("bytes_client_to_server", 0) + session.get("bytes_server_to_client", 0)
    )
    key_size = leaf.get("public_key_size")

    port = session.get("server_port", 0)
    if port in _IMPLICIT_PORTS:
        port_class = 0.0
    elif port in _UPGRADE_PORTS:
        port_class = 0.5
    else:
        port_class = 1.0

    values = {
        "encryption_state": _ENCRYPTION_RANK.get(session.get("encryption_state"), 0.4),
        "tls_version_rank": _VERSION_RANK.get(tls.get("negotiated_version"), 0.5),
        "cipher_strength": _cipher_strength(tls),
        "forward_secrecy": 1.0 if tls.get("forward_secrecy") == "yes" else (
            0.5 if tls.get("forward_secrecy") in (None, "unknown", "unavailable") else 0.0
        ),
        "aead_cipher": 1.0 if tls.get("cipher_aead") else 0.0,
        "weak_offer_ratio": (len(weak_offered) / len(offered)) if offered else 0.0,
        "offered_cipher_count": math.log1p(len(offered)) / math.log1p(64),
        "cleartext_auth": 1.0 if session.get("cleartext_auth_observed") else 0.0,
        "cleartext_transaction": 1.0 if session.get("cleartext_transaction_observed") else 0.0,
        "starttls_offered": 1.0 if session.get("starttls_offered") else 0.0,
        "starttls_completed": 1.0 if session.get("starttls_accepted") else 0.0,
        "certificate_observable": 1.0 if certificate.get("present") else 0.0,
        "certificate_key_strength": (min(key_size, 4096) / 4096.0) if key_size else 0.5,
        "certificate_weak_signature": 1.0 if leaf.get("signature_hash") in (
            "md5", "md2", "md4", "sha1"
        ) else 0.0,
        "certificate_expired": 1.0 if (
            leaf.get("is_expired") or leaf.get("is_not_yet_valid")
        ) else 0.0,
        "certificate_self_signed": 1.0 if leaf.get("self_signed") else 0.0,
        "hostname_match": _HOSTNAME_RANK.get(leaf.get("hostname_match", "unavailable"), 0.5),
        "handshake_complete": 1.0 if tls.get("handshake_complete") else 0.0,
        "fatal_alert": 1.0 if tls.get("fatal_alert") else 0.0,
        "gap_ratio": (
            session.get("missing_bytes", 0) / total_bytes if total_bytes else 0.0
        ),
        "retransmission_ratio": (
            session.get("retransmission_count", 0) / session["packet_count"]
            if session.get("packet_count")
            else 0.0
        ),
        "duration_log": (
            math.log1p(max(0.0, session.get("duration_seconds") or 0.0)) / math.log1p(600)
        ),
        "bytes_log": math.log1p(total_bytes) / math.log1p(1_000_000),
        "packet_count_log": math.log1p(session.get("packet_count", 0)) / math.log1p(1000),
        "port_class": port_class,
        "protocol_class": _PROTOCOL_RANK.get(session.get("protocol"), 0.0),
        "protocol_confidence": float(session.get("protocol_confidence") or 0.0),
    }
    return {name: float(min(1.0, max(0.0, values[name]))) for name in FEATURE_NAMES}


def schema_documentation() -> list[dict[str, str]]:
    return [
        {"name": s.name, "description": s.description, "direction": s.direction}
        for s in FEATURE_SPECS
    ]

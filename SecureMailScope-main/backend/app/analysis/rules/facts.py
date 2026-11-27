"""Build the fact dictionary that rules and ML features are evaluated against.

This is the single documented contract between the packet analysers and
everything downstream. Rule YAML references these dotted paths, so adding a
fact here is what makes it available to analysts writing policy.
"""

from __future__ import annotations

from typing import Any

from app.analysis.protocols.starttls import ProtocolAnalysis
from app.analysis.tcp_reassembly import TCPSession
from app.analysis.tls.certificates import CertificateAnalysis
from app.analysis.tls.constants import cipher_suite_info, version_rank
from app.analysis.tls.handshake import HandshakeAnalysis

FACT_SCHEMA_VERSION = "1.1.0"

SUBMISSION_PORTS = {587, 465}


def build_facts(
    session: TCPSession,
    protocol: ProtocolAnalysis,
    handshake: HandshakeAnalysis | None,
    certificates: list[CertificateAnalysis],
) -> dict[str, Any]:
    c2s = session.client_to_server
    s2c = session.server_to_client

    facts: dict[str, Any] = {
        "session": {
            "protocol": protocol.protocol,
            "protocol_confidence": round(protocol.confidence, 3),
            "protocol_evidence": protocol.evidence,
            "encryption_state": protocol.encryption_state,
            "starttls_state": protocol.starttls_state,
            "starttls_offered": protocol.starttls_offered,
            "starttls_requested": protocol.starttls_requested,
            "starttls_accepted": protocol.starttls_accepted,
            "cleartext_auth_observed": protocol.cleartext_auth_observed,
            "cleartext_transaction_observed": protocol.cleartext_transaction_observed,
            "auth_mechanisms": protocol.auth_mechanisms,
            "capabilities": protocol.capabilities,
            "client_ip": session.client_ip,
            "client_port": session.client_port,
            "server_ip": session.server_ip,
            "server_port": session.server_port,
            "ip_version": session.ip_version,
            "is_submission_port": session.server_port in SUBMISSION_PORTS,
            "packet_count": session.packet_count,
            "duration_seconds": session.duration_seconds,
            "bytes_client_to_server": c2s.byte_count,
            "bytes_server_to_client": s2c.byte_count,
            "retransmission_count": c2s.retransmissions + s2c.retransmissions,
            "out_of_order_count": c2s.out_of_order + s2c.out_of_order,
            "duplicate_segment_count": c2s.duplicates + s2c.duplicates,
            "gap_count": len(c2s.gaps) + len(s2c.gaps),
            "missing_bytes": c2s.missing_bytes + s2c.missing_bytes,
            "termination": session.termination,
            "complete_handshake": session.complete_handshake,
            "truncated_by_limit": session.truncated_by_limit,
            "indicators": dict(protocol.indicators),
            "notes": list(protocol.notes),
        },
        "availability": {},
    }

    if handshake is None:
        facts["tls"] = {
            "present": False,
            "offered_versions": [],
            "offered_cipher_names": [],
            "alerts": [],
            "alert_descriptions": [],
            "fatal_alert": False,
            "handshake_complete": False,
            "certificate_visibility": "unavailable",
            "sslv2_client_hello": False,
        }
        facts["certificate"] = {"present": False, "chain_length": 0}
        return facts

    offered_names = [entry["name"] for entry in handshake.offered_cipher_suites]
    offered_infos = [
        cipher_suite_info(int(entry["id"], 16)) for entry in handshake.offered_cipher_suites
    ]
    negotiated = handshake.negotiated_cipher_info

    facts["tls"] = {
        "present": True,
        "record_version": handshake.record_version,
        "client_max_version": handshake.client_max_version,
        "offered_versions": handshake.offered_versions,
        "negotiated_version": handshake.negotiated_version,
        "negotiated_version_rank": (
            version_rank(handshake.negotiated_version) if handshake.negotiated_version else -1
        ),
        "version_source": handshake.version_source,
        "client_hello_seen": handshake.client_hello_seen,
        "server_hello_seen": handshake.server_hello_seen,
        "handshake_complete": handshake.handshake_complete,
        "sslv2_client_hello": handshake.sslv2_client_hello,
        "negotiated_cipher_suite": handshake.negotiated_cipher_suite,
        "negotiated_cipher_id": (
            f"0x{handshake.negotiated_cipher_id:04X}"
            if handshake.negotiated_cipher_id is not None
            else None
        ),
        "offered_cipher_names": offered_names,
        "offered_cipher_count": len(offered_names),
        "offered_weak_ciphers": [i.name for i in offered_infos if i.weak_cipher],
        "offered_export_ciphers": [i.name for i in offered_infos if i.export_grade],
        "offered_anonymous_ciphers": [i.name for i in offered_infos if i.anonymous],
        "offered_null_ciphers": [i.name for i in offered_infos if i.null_encryption],
        "offered_no_pfs_ciphers": [
            i.name for i in offered_infos if i.forward_secrecy == "no" and not i.is_scsv
        ],
        "key_exchange": handshake.key_exchange,
        "authentication": handshake.authentication,
        "encryption_algorithm": handshake.encryption_algorithm,
        "mac_algorithm": handshake.mac_algorithm,
        "forward_secrecy": handshake.forward_secrecy,
        "cipher_weak": bool(negotiated and negotiated.weak_cipher),
        "cipher_anonymous": bool(negotiated and negotiated.anonymous),
        "cipher_export_grade": bool(negotiated and negotiated.export_grade),
        "cipher_null_encryption": bool(negotiated and negotiated.null_encryption),
        "cipher_weak_mac": bool(negotiated and negotiated.weak_mac),
        "cipher_aead": bool(negotiated and negotiated.aead),
        "cipher_family": (negotiated.encryption.split("_")[0] if negotiated else None),
        "supported_groups": handshake.supported_groups,
        "negotiated_group": handshake.negotiated_group,
        "signature_algorithms": handshake.signature_algorithms,
        "alpn_offered": handshake.alpn_offered,
        "alpn_selected": handshake.alpn_selected,
        "sni": handshake.sni,
        "session_reuse": handshake.session_reuse,
        "renegotiation_info": handshake.renegotiation_info,
        "compression_methods": handshake.compression_methods,
        "compression_enabled": any(
            method not in ("null", None) for method in handshake.compression_methods
        ),
        "certificate_visibility": handshake.certificate_visibility,
        "alerts": [f"{a.level}:{a.description}" for a in handshake.alerts],
        "alert_descriptions": [a.description for a in handshake.alerts],
        "fatal_alert": any(a.level == "fatal" for a in handshake.alerts),
        "client_scan_status": handshake.client_scan_status,
        "server_scan_status": handshake.server_scan_status,
        "parse_notes": handshake.parse_notes,
    }
    facts["availability"] = {
        f"tls.{key}": value for key, value in handshake.field_availability.items()
    }
    facts["availability"]["tls.certificates"] = handshake.certificate_visibility

    if not certificates:
        facts["certificate"] = {
            "present": False,
            "chain_length": 0,
            "visibility": handshake.certificate_visibility,
        }
        return facts

    leaf = certificates[0]
    parsed = [c for c in certificates if c.parse_status == "parsed"]
    key_sizes = [c.public_key_size for c in parsed if c.public_key_size]
    facts["certificate"] = {
        "present": True,
        "visibility": handshake.certificate_visibility,
        "chain_length": len(certificates),
        "unparsable_count": sum(1 for c in certificates if c.parse_status != "parsed"),
        "any_expired": any(c.is_expired for c in parsed),
        "any_not_yet_valid": any(c.is_not_yet_valid for c in parsed),
        "any_self_signed": any(c.self_signed for c in parsed),
        "weak_signature_hashes": sorted(
            {c.signature_hash for c in parsed if c.signature_hash in ("md5", "md2", "md4", "sha1")}
        ),
        "min_key_size": min(key_sizes) if key_sizes else None,
        "chain_statuses": [c.chain_status for c in certificates],
        "leaf": {
            "subject": leaf.subject,
            "subject_common_name": leaf.subject_common_name,
            "issuer": leaf.issuer,
            "serial_number": leaf.serial_number,
            "sha256_fingerprint": leaf.sha256_fingerprint,
            "parse_status": leaf.parse_status,
            "public_key_algorithm": leaf.public_key_algorithm,
            "public_key_size": leaf.public_key_size,
            "public_key_curve": leaf.public_key_curve,
            "signature_algorithm": leaf.signature_algorithm,
            "signature_hash": leaf.signature_hash,
            "is_expired": leaf.is_expired,
            "is_not_yet_valid": leaf.is_not_yet_valid,
            "days_until_expiry": leaf.days_until_expiry,
            "validity_days": leaf.validity_days,
            "self_signed": leaf.self_signed,
            "chain_status": leaf.chain_status,
            "hostname_match": leaf.hostname_match,
            "expected_hostname": leaf.expected_hostname,
            "san_dns": leaf.san_dns,
            "san_dns_count": len(leaf.san_dns),
            "basic_constraints_ca": leaf.basic_constraints_ca,
            "key_usage": leaf.key_usage,
            "extended_key_usage": leaf.extended_key_usage,
            "has_key_usage": bool(leaf.key_usage),
        },
    }
    return facts

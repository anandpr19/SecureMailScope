"""Build the canonical report document.

All three export formats render this one structure, so JSON, HTML and PDF are
guaranteed to carry identical results rather than three parallel queries that
can drift apart.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, selectinload

from app.analysis.ml.features import schema_documentation
from app.models import AnalysisFeature, Capture, Certificate, Finding, NetworkSession

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = {"confirmed": 0, "suspicious": 1, "informational": 2}


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def _sort_key(finding: Finding) -> tuple:
    return (
        SEVERITY_ORDER.get(finding.severity, 9),
        STATUS_ORDER.get(finding.status, 9),
        finding.rule_id,
    )


def _tally(values) -> list[dict]:
    counts: dict[str, int] = {}
    for value in values:
        key = str(value) if value is not None else "unknown"
        counts[key] = counts.get(key, 0) + 1
    return [
        {"key": key, "count": count}
        for key, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _executive_summary(
    capture: Capture, findings: list[Finding], sessions: list[NetworkSession]
) -> dict:
    confirmed = [f for f in findings if f.status == "confirmed"]
    suspicious = [f for f in findings if f.status == "suspicious"]
    critical_high = [f for f in confirmed if f.severity in ("critical", "high")]
    cleartext = [s for s in sessions if s.encryption_state in
                 ("cleartext", "starttls_failed_cleartext")]
    credential_exposure = [s for s in sessions if s.cleartext_auth_observed]
    encrypted = [s for s in sessions if s.encryption_state in
                 ("implicit_tls", "starttls_upgraded")]

    headline_parts = []
    if credential_exposure:
        headline_parts.append(
            f"{len(credential_exposure)} session(s) authenticated before any encryption, "
            "exposing credentials on the wire"
        )
    if cleartext:
        headline_parts.append(
            f"{len(cleartext)} of {len(sessions)} session(s) carried email traffic without "
            "transport encryption"
        )
    if not headline_parts and sessions:
        headline_parts.append(
            f"all {len(sessions)} analysed session(s) established transport encryption"
        )
    if not sessions:
        headline_parts.append("no TCP sessions were reconstructed from this capture")

    return {
        "headline": "; ".join(headline_parts) + ".",
        "posture_score": capture.posture_score,
        "risk_classification": capture.risk_classification,
        "sessions_analyzed": len(sessions),
        "sessions_encrypted": len(encrypted),
        "sessions_cleartext": len(cleartext),
        "sessions_with_credential_exposure": len(credential_exposure),
        "findings_total": len(findings),
        "findings_confirmed": len(confirmed),
        "findings_suspicious": len(suspicious),
        "findings_critical_or_high": len(critical_high),
        "distinct_rules_triggered": len({f.rule_id for f in findings}),
    }


def _recommendations(findings: list[Finding]) -> list[dict]:
    """Deduplicated, rule-linked remediation. No generated prose."""
    seen: dict[str, dict] = {}
    for finding in sorted(findings, key=_sort_key):
        if finding.status == "informational":
            continue
        entry = seen.get(finding.rule_id)
        if entry is None:
            seen[finding.rule_id] = {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "status": finding.status,
                "standards": finding.standards or [],
                "remediation": finding.remediation,
                "affected_sessions": 1 if finding.session_id else 0,
            }
        elif finding.session_id:
            entry["affected_sessions"] += 1
    return list(seen.values())


def build_report(
    db: Session, capture: Capture, *, generated_at: datetime | None = None
) -> dict[str, Any]:
    generated_at = generated_at or datetime.now(UTC)

    sessions = (
        db.query(NetworkSession)
        .options(selectinload(NetworkSession.handshake))
        .filter(NetworkSession.capture_id == capture.id)
        .order_by(NetworkSession.stream_index)
        .all()
    )
    findings = (
        db.query(Finding).filter(Finding.capture_id == capture.id).all()
    )
    findings.sort(key=_sort_key)
    features = {
        row.session_id: row
        for row in db.query(AnalysisFeature)
        .filter(AnalysisFeature.capture_id == capture.id)
        .all()
    }

    findings_by_session: dict[str | None, list[Finding]] = {}
    for finding in findings:
        findings_by_session.setdefault(finding.session_id, []).append(finding)

    certificates_inventory: list[dict] = []
    session_documents: list[dict] = []

    for session in sessions:
        handshake = session.handshake
        certificates = []
        if handshake is not None:
            certificates = (
                db.query(Certificate)
                .filter(Certificate.handshake_id == handshake.id)
                .order_by(Certificate.chain_position)
                .all()
            )
        feature_row = features.get(session.id)

        certificate_docs = []
        for certificate in certificates:
            document = {
                "chain_position": certificate.chain_position,
                "subject": certificate.subject,
                "subject_common_name": certificate.subject_common_name,
                "issuer": certificate.issuer,
                "serial_number": certificate.serial_number,
                "sha256_fingerprint": certificate.sha256_fingerprint,
                "not_before": _iso(certificate.not_before),
                "not_after": _iso(certificate.not_after),
                "is_expired": certificate.is_expired,
                "is_not_yet_valid": certificate.is_not_yet_valid,
                "days_until_expiry": certificate.days_until_expiry,
                "validity_days": certificate.validity_days,
                "public_key_algorithm": certificate.public_key_algorithm,
                "public_key_size": certificate.public_key_size,
                "public_key_curve": certificate.public_key_curve,
                "signature_algorithm": certificate.signature_algorithm,
                "signature_hash": certificate.signature_hash,
                "san_dns": certificate.san_dns or [],
                "san_ip": certificate.san_ip or [],
                "basic_constraints_ca": certificate.basic_constraints_ca,
                "key_usage": certificate.key_usage or [],
                "extended_key_usage": certificate.extended_key_usage or [],
                "self_signed": certificate.self_signed,
                "chain_status": certificate.chain_status,
                "chain_notes": certificate.chain_notes or [],
                "hostname_match": certificate.hostname_match,
                "expected_hostname": certificate.expected_hostname,
                "parse_status": certificate.parse_status,
            }
            certificate_docs.append(document)
            certificates_inventory.append(
                {**document, "stream_index": session.stream_index, "server_ip": session.server_ip}
            )

        handshake_doc = None
        if handshake is not None:
            handshake_doc = {
                "client_hello_seen": handshake.client_hello_seen,
                "server_hello_seen": handshake.server_hello_seen,
                "handshake_complete": handshake.handshake_complete,
                "record_version": handshake.record_version,
                "client_max_version": handshake.client_max_version,
                "offered_versions": handshake.offered_versions or [],
                "negotiated_version": handshake.negotiated_version,
                "version_source": handshake.version_source,
                "negotiated_cipher_suite": handshake.negotiated_cipher_suite,
                "offered_cipher_suites": handshake.offered_cipher_suites or [],
                "key_exchange": handshake.key_exchange,
                "authentication": handshake.authentication,
                "encryption_algorithm": handshake.encryption_algorithm,
                "mac_algorithm": handshake.mac_algorithm,
                "forward_secrecy": handshake.forward_secrecy,
                "supported_groups": handshake.supported_groups or [],
                "negotiated_group": handshake.negotiated_group,
                "signature_algorithms": handshake.signature_algorithms or [],
                "alpn_offered": handshake.alpn_offered or [],
                "alpn_selected": handshake.alpn_selected,
                "sni": handshake.sni,
                "session_reuse": handshake.session_reuse,
                "renegotiation_info": handshake.renegotiation_info,
                "compression_methods": handshake.compression_methods or [],
                "certificate_visibility": handshake.certificate_visibility,
                "alerts": handshake.alerts or [],
                "field_availability": handshake.field_availability or {},
            }

        session_documents.append(
            {
                "id": session.id,
                "stream_index": session.stream_index,
                "client": f"{session.client_ip}:{session.client_port}",
                "server": f"{session.server_ip}:{session.server_port}",
                "ip_version": session.ip_version,
                "protocol": session.protocol,
                "protocol_confidence": session.protocol_confidence,
                "protocol_evidence": session.protocol_evidence,
                "encryption_state": session.encryption_state,
                "starttls_state": session.starttls_state,
                "starttls_offered": session.starttls_offered,
                "starttls_requested": session.starttls_requested,
                "starttls_accepted": session.starttls_accepted,
                "cleartext_auth_observed": session.cleartext_auth_observed,
                "auth_mechanisms": session.auth_mechanisms or [],
                "server_banner": session.server_banner,
                "capabilities": session.ehlo_capabilities or [],
                "packets": session.packet_count,
                "packet_range": [session.first_packet_index, session.last_packet_index],
                "bytes_client_to_server": session.bytes_client_to_server,
                "bytes_server_to_client": session.bytes_server_to_client,
                "retransmission_count": session.retransmission_count,
                "out_of_order_count": session.out_of_order_count,
                "duplicate_segment_count": session.duplicate_segment_count,
                "gap_count": session.gap_count,
                "missing_bytes": session.missing_bytes,
                "termination": session.termination,
                "complete_handshake": session.complete_handshake,
                "started_at": _iso(session.started_at),
                "ended_at": _iso(session.ended_at),
                "duration_seconds": session.duration_seconds,
                "timeline": session.protocol_timeline or [],
                "notes": session.notes or [],
                "handshake": handshake_doc,
                "certificates": certificate_docs,
                "anomaly": (
                    {
                        "label": feature_row.anomaly_label,
                        "score": feature_row.anomaly_score,
                        "contributions": feature_row.contributions or [],
                        "feature_schema_version": feature_row.schema_version,
                    }
                    if feature_row
                    else None
                ),
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "title": f.title,
                        "severity": f.severity,
                        "confidence": f.confidence,
                        "status": f.status,
                        "evidence": f.evidence or {},
                        "standards": f.standards or [],
                        "remediation": f.remediation,
                    }
                    for f in findings_by_session.get(session.id, [])
                ],
            }
        )

    anomaly_detail = capture.anomaly_detail or {"status": "not_run"}
    return {
        "report_schema_version": "1.0.0",
        "generated_at": _iso(generated_at),
        "case": {
            "case_reference": capture.case_reference,
            "notes": capture.notes,
        },
        "capture": {
            "id": capture.id,
            "original_filename": capture.original_filename,
            "stored_filename": capture.stored_filename,
            "sha256": capture.sha256,
            "size_bytes": capture.size_bytes,
            "file_format": capture.file_format,
            "link_type": capture.link_type,
            "packet_count": capture.packet_count,
            "truncated": capture.truncated,
            "capture_started_at": _iso(capture.capture_started_at),
            "capture_ended_at": _iso(capture.capture_ended_at),
            "uploaded_at": _iso(capture.created_at),
            "retention_expires_at": _iso(capture.expires_at),
        },
        "versions": {
            "tool_version": capture.tool_version,
            "rule_set_version": capture.rule_set.version if capture.rule_set else None,
            "rule_set_effective_date": (
                capture.rule_set.effective_date if capture.rule_set else None
            ),
            "rule_set_content_hash": capture.rule_set.content_hash if capture.rule_set else None,
            "rule_set_sources": capture.rule_set.sources if capture.rule_set else [],
            "feature_schema_version": capture.feature_schema_version,
            "scoring_model_version": (capture.scoring_detail or {}).get("model_version"),
            "report_schema_version": "1.0.0",
        },
        "executive_summary": _executive_summary(capture, findings, sessions),
        "scoring": capture.scoring_detail or {},
        "inventory": {
            "protocols": _tally(s.protocol for s in sessions),
            "encryption_states": _tally(s.encryption_state for s in sessions),
            "starttls_states": _tally(s.starttls_state for s in sessions),
            "tls_versions": _tally(
                s.handshake.negotiated_version if s.handshake else None for s in sessions
            ),
            "cipher_suites": _tally(
                s.handshake.negotiated_cipher_suite if s.handshake else None for s in sessions
            ),
            "certificate_visibility": _tally(
                s.handshake.certificate_visibility if s.handshake else "unavailable"
                for s in sessions
            ),
            "certificate_chain_status": _tally(
                c["chain_status"] for c in certificates_inventory
            ),
            "server_endpoints": _tally(
                f"{s.server_ip}:{s.server_port}" for s in sessions
            ),
        },
        "certificates": certificates_inventory,
        "findings": [
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "category": f.category,
                "evidence": f.evidence or {},
                "standards": f.standards or [],
                "remediation": f.remediation,
                "session_id": f.session_id,
                "packet_range": f.packet_range,
            }
            for f in findings
        ],
        "findings_by_severity": _tally(f.severity for f in findings),
        "findings_by_status": _tally(f.status for f in findings),
        "sessions": session_documents,
        "anomaly_analysis": {
            **anomaly_detail,
            "note": (
                "Anomaly results describe statistical deviation within this capture. "
                "They are not confirmed attacks and never contribute to the posture score."
            ),
            "feature_schema": schema_documentation(),
        },
        "recommendations": _recommendations(findings),
        "limitations": capture.analysis_limitations or [],
    }

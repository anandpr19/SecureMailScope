"""Write a :class:`CaptureAnalysis` into the relational model."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.analysis.pipeline import CaptureAnalysis
from app.analysis.redaction import sanitize_text
from app.models import (
    AnalysisFeature,
    Capture,
    Certificate,
    Finding,
    NetworkSession,
    TLSHandshake,
)
from app.services.ruleset import record_ruleset_version

_SEVERITY_WEIGHTS = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.0}


def _to_datetime(value: float | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, tz=UTC)


def persist_analysis(
    db: Session,
    capture: Capture,
    analysis: CaptureAnalysis,
    ruleset,
    *,
    retention_days: int,
    tool_version: str,
) -> None:
    """Replace any previous results for ``capture`` with this analysis."""
    db.query(Finding).filter(Finding.capture_id == capture.id).delete(synchronize_session=False)
    db.query(AnalysisFeature).filter(
        AnalysisFeature.capture_id == capture.id
    ).delete(synchronize_session=False)
    db.query(NetworkSession).filter(
        NetworkSession.capture_id == capture.id
    ).delete(synchronize_session=False)
    db.flush()

    rule_row = record_ruleset_version(db, ruleset)
    metadata = analysis.metadata

    capture.file_format = metadata.file_format
    capture.link_type = metadata.link_type
    capture.packet_count = metadata.packet_count
    capture.truncated = metadata.truncated
    capture.capture_started_at = _to_datetime(metadata.first_timestamp)
    capture.capture_ended_at = _to_datetime(metadata.last_timestamp)
    capture.posture_score = analysis.score.score
    capture.risk_classification = analysis.score.classification
    capture.scoring_detail = analysis.score.as_dict()
    capture.anomaly_status = analysis.anomaly.status
    capture.anomaly_detail = analysis.anomaly.as_dict()
    capture.analysis_limitations = analysis.limitations
    capture.rule_set_id = rule_row.id
    capture.feature_schema_version = analysis.feature_schema_version
    capture.tool_version = tool_version
    capture.expires_at = datetime.now(UTC) + timedelta(days=retention_days)

    anomaly_by_key = {s.session_id: s for s in analysis.anomaly.sessions}
    session_rows: dict[str, NetworkSession] = {}

    for result in analysis.sessions:
        tcp = result.session
        protocol = result.protocol
        row = NetworkSession(
            capture_id=capture.id,
            flow_key=tcp.flow_key,
            stream_index=tcp.stream_index,
            client_ip=tcp.client_ip,
            client_port=tcp.client_port,
            server_ip=tcp.server_ip,
            server_port=tcp.server_port,
            ip_version=tcp.ip_version,
            protocol=protocol.protocol,
            protocol_confidence=round(protocol.confidence, 4),
            protocol_evidence=protocol.evidence,
            encryption_state=protocol.encryption_state,
            starttls_state=protocol.starttls_state,
            starttls_offered=protocol.starttls_offered,
            starttls_requested=protocol.starttls_requested,
            starttls_accepted=protocol.starttls_accepted,
            cleartext_auth_observed=protocol.cleartext_auth_observed,
            auth_mechanisms=[sanitize_text(m, limit=64) for m in protocol.auth_mechanisms],
            server_banner=sanitize_text(protocol.server_banner),
            ehlo_capabilities=[sanitize_text(c, limit=96) for c in protocol.capabilities],
            packet_count=tcp.packet_count,
            first_packet_index=tcp.first_packet_index,
            last_packet_index=tcp.last_packet_index,
            bytes_client_to_server=tcp.client_to_server.byte_count,
            bytes_server_to_client=tcp.server_to_client.byte_count,
            retransmission_count=(
                tcp.client_to_server.retransmissions + tcp.server_to_client.retransmissions
            ),
            out_of_order_count=(
                tcp.client_to_server.out_of_order + tcp.server_to_client.out_of_order
            ),
            duplicate_segment_count=(
                tcp.client_to_server.duplicates + tcp.server_to_client.duplicates
            ),
            gap_count=len(tcp.client_to_server.gaps) + len(tcp.server_to_client.gaps),
            missing_bytes=(
                tcp.client_to_server.missing_bytes + tcp.server_to_client.missing_bytes
            ),
            termination=tcp.termination,
            complete_handshake=tcp.complete_handshake,
            started_at=_to_datetime(tcp.first_timestamp),
            ended_at=_to_datetime(tcp.last_timestamp),
            duration_seconds=tcp.duration_seconds,
            protocol_timeline=[entry.as_dict() for entry in protocol.timeline],
            notes=[sanitize_text(n, limit=400) for n in protocol.notes],
        )
        db.add(row)
        db.flush()
        session_rows[result.key] = row

        handshake = result.handshake
        if handshake is not None:
            hs_row = TLSHandshake(
                session_id=row.id,
                client_hello_seen=handshake.client_hello_seen,
                server_hello_seen=handshake.server_hello_seen,
                handshake_complete=handshake.handshake_complete,
                record_version=handshake.record_version,
                client_max_version=handshake.client_max_version,
                offered_versions=handshake.offered_versions,
                negotiated_version=handshake.negotiated_version,
                version_source=handshake.version_source,
                offered_cipher_suites=handshake.offered_cipher_suites,
                negotiated_cipher_suite=handshake.negotiated_cipher_suite,
                negotiated_cipher_id=handshake.negotiated_cipher_id,
                key_exchange=handshake.key_exchange,
                authentication=handshake.authentication,
                encryption_algorithm=handshake.encryption_algorithm,
                mac_algorithm=handshake.mac_algorithm,
                forward_secrecy=handshake.forward_secrecy,
                supported_groups=handshake.supported_groups,
                negotiated_group=handshake.negotiated_group,
                signature_algorithms=handshake.signature_algorithms,
                peer_signature_algorithm=handshake.peer_signature_algorithm,
                alpn_offered=handshake.alpn_offered,
                alpn_selected=handshake.alpn_selected,
                sni=sanitize_text(handshake.sni, limit=255),
                session_reuse=handshake.session_reuse,
                renegotiation_info=handshake.renegotiation_info,
                compression_methods=handshake.compression_methods,
                certificate_visibility=handshake.certificate_visibility,
                alerts=[
                    {
                        "level": a.level,
                        "description": a.description,
                        "code": a.code,
                        "direction": a.direction,
                    }
                    for a in handshake.alerts
                ],
                field_availability=handshake.field_availability,
                first_packet_index=tcp.first_packet_index,
                last_packet_index=tcp.last_packet_index,
            )
            db.add(hs_row)
            db.flush()

            for certificate in result.certificates:
                db.add(
                    Certificate(
                        handshake_id=hs_row.id,
                        chain_position=certificate.chain_position,
                        subject=sanitize_text(certificate.subject, limit=1024),
                        subject_common_name=sanitize_text(
                            certificate.subject_common_name, limit=255
                        ),
                        issuer=sanitize_text(certificate.issuer, limit=1024),
                        issuer_common_name=sanitize_text(
                            certificate.issuer_common_name, limit=255
                        ),
                        serial_number=certificate.serial_number,
                        sha256_fingerprint=certificate.sha256_fingerprint,
                        not_before=certificate.not_before,
                        not_after=certificate.not_after,
                        is_expired=certificate.is_expired,
                        is_not_yet_valid=certificate.is_not_yet_valid,
                        days_until_expiry=certificate.days_until_expiry,
                        validity_days=certificate.validity_days,
                        public_key_algorithm=certificate.public_key_algorithm,
                        public_key_size=certificate.public_key_size,
                        public_key_curve=certificate.public_key_curve,
                        signature_algorithm=certificate.signature_algorithm,
                        signature_hash=certificate.signature_hash,
                        version=certificate.version,
                        san_dns=[sanitize_text(n, limit=255) for n in certificate.san_dns],
                        san_ip=certificate.san_ip,
                        basic_constraints_ca=certificate.basic_constraints_ca,
                        path_length=certificate.path_length,
                        key_usage=certificate.key_usage,
                        extended_key_usage=certificate.extended_key_usage,
                        self_signed=certificate.self_signed,
                        chain_status=certificate.chain_status,
                        chain_notes=certificate.chain_notes,
                        hostname_match=certificate.hostname_match,
                        expected_hostname=sanitize_text(
                            certificate.expected_hostname, limit=255
                        ),
                        parse_status=certificate.parse_status,
                        parse_error=sanitize_text(certificate.parse_error, limit=400),
                    )
                )

        anomaly = anomaly_by_key.get(result.key)
        db.add(
            AnalysisFeature(
                capture_id=capture.id,
                session_id=row.id,
                schema_version=analysis.feature_schema_version,
                features=result.features,
                anomaly_score=anomaly.score if anomaly else None,
                anomaly_label=anomaly.label if anomaly else None,
                contributions=anomaly.contributions if anomaly else None,
            )
        )

    for finding in analysis.findings:
        session_row = session_rows.get(finding["session_key"])
        db.add(
            Finding(
                capture_id=capture.id,
                session_id=session_row.id if session_row else None,
                rule_id=finding["rule_id"],
                rule_version=finding["rule_version"],
                title=finding["title"],
                description=finding["description"],
                severity=finding["severity"],
                severity_weight=_SEVERITY_WEIGHTS.get(finding["severity"], 0.0),
                confidence=finding["confidence"],
                status=finding["status"],
                category=finding["category"],
                evidence=finding["evidence"],
                standards=finding["standards"],
                remediation=finding["remediation"],
                packet_range=finding["packet_range"],
            )
        )
    db.flush()

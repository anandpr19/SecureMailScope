"""End-to-end passive analysis of one capture file.

Order of operations, each stage feeding the next:

    read → reassemble → identify → STARTTLS state machine → TLS handshake
         → certificates → facts → rules → features → anomaly → score

The pipeline touches only the local filesystem. It never opens a socket, never
captures live traffic and never requires elevated privileges.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.analysis.ml.anomaly import AnomalyResult, detect_anomalies
from app.analysis.ml.features import FEATURE_SCHEMA_VERSION, build_feature_vector
from app.analysis.pcap_reader import CaptureMetadata, read_tcp_packets
from app.analysis.protocols.detector import identify_and_analyze, tls_payloads
from app.analysis.protocols.starttls import ProtocolAnalysis
from app.analysis.rules.engine import RuleSkip, evaluate
from app.analysis.rules.facts import build_facts
from app.analysis.rules.loader import RuleSet
from app.analysis.scoring import ScoreResult, compute_score
from app.analysis.tcp_reassembly import TCPSession, reassemble
from app.analysis.tls.certificates import CertificateAnalysis, analyze_chain
from app.analysis.tls.handshake import HandshakeAnalysis, analyze_handshake

ENCRYPTED_STATES = {"implicit_tls", "starttls_upgraded", "tls_without_negotiation"}


@dataclass(slots=True)
class SessionResult:
    session: TCPSession
    protocol: ProtocolAnalysis
    handshake: HandshakeAnalysis | None
    certificates: list[CertificateAnalysis]
    facts: dict[str, Any]
    features: dict[str, float]
    findings: list[dict] = field(default_factory=list)
    skips: list[RuleSkip] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"stream-{self.session.stream_index}"


@dataclass(slots=True)
class CaptureAnalysis:
    metadata: CaptureMetadata
    sessions: list[SessionResult]
    findings: list[dict]
    score: ScoreResult
    anomaly: AnomalyResult
    ruleset_version: str
    ruleset_hash: str
    feature_schema_version: str
    limitations: list[str]
    dropped_sessions: int
    analyzed_at: datetime


def _refine_encryption_state(
    protocol: ProtocolAnalysis, handshake: HandshakeAnalysis | None
) -> None:
    """Correct the state once the TLS handshake outcome is known.

    The protocol state machine can only see that TLS *bytes* followed the
    upgrade. Whether the handshake actually succeeded is a TLS-layer fact, so
    a failed negotiation is downgraded here rather than reported as encrypted.
    """
    if handshake is None or protocol.encryption_state not in ENCRYPTED_STATES:
        return
    if handshake.handshake_complete:
        return
    fatal = any(alert.level == "fatal" for alert in handshake.alerts)
    if fatal:
        protocol.encryption_state = "tls_handshake_failed"
        descriptions = ", ".join(sorted({a.description for a in handshake.alerts}))
        protocol.note(
            f"TLS handshake ended in a fatal alert ({descriptions}); no encrypted "
            "channel was established for this session"
        )
    elif not handshake.server_hello_seen:
        protocol.encryption_state = "tls_handshake_incomplete"
        protocol.note(
            "TLS bytes were observed but no ServerHello was captured; the outcome of "
            "the negotiation is not determinable from this capture"
        )


def _capture_limitations(
    metadata: CaptureMetadata, sessions: list[SessionResult], dropped: int
) -> list[str]:
    limitations: list[str] = [
        "Passive analysis only: no traffic was generated, no endpoint was probed and "
        "no encrypted payload was decrypted.",
        "No trust anchors are bundled, so certificate chains are assessed structurally. "
        "A chain reported as consistent is not thereby trusted.",
        "Certificate revocation status (CRL/OCSP) is never checked; that would require "
        "network access.",
    ]
    if metadata.truncated:
        limitations.append(
            "The capture file is truncated. Packets after the truncation point were not "
            "analysed and findings may be incomplete."
        )
    if metadata.limit_reached:
        limitations.append(
            f"The configured packet limit was reached after {metadata.packet_count} packets; "
            "the remainder of the file was not read."
        )
    if metadata.decode_errors:
        limitations.append(
            f"{metadata.decode_errors} packet(s) could not be decoded at the link or network "
            "layer and were skipped."
        )
    if metadata.non_ip_packets:
        limitations.append(
            f"{metadata.non_ip_packets} non-TCP/IP packet(s) were present and are outside "
            "the scope of this analysis."
        )
    if dropped:
        limitations.append(
            f"{dropped} session(s) exceeded the configured per-capture session limit and were "
            "not reconstructed."
        )

    tls13 = sum(
        1
        for s in sessions
        if s.handshake and s.handshake.certificate_visibility == "requires_keylog"
    )
    if tls13:
        limitations.append(
            f"{tls13} session(s) negotiated TLS 1.3, which encrypts the server Certificate "
            "message. Certificate posture for those sessions is not passively observable "
            "and is reported as 'requires_keylog' rather than guessed."
        )
    gaps = sum(1 for s in sessions if s.facts["session"]["gap_count"])
    if gaps:
        limitations.append(
            f"{gaps} session(s) have gaps in the reconstructed byte stream; analysis of those "
            "sessions is based on partial evidence."
        )
    truncated_streams = sum(1 for s in sessions if s.session.truncated_by_limit)
    if truncated_streams:
        limitations.append(
            f"{truncated_streams} session(s) exceeded the per-direction byte limit and were "
            "only partially reassembled."
        )
    return limitations


def analyze_capture(
    path: Path,
    ruleset: RuleSet,
    scoring_model: dict,
    *,
    max_packets: int = 500_000,
    max_sessions: int = 20_000,
    max_stream_bytes: int = 4 << 20,
    anomaly_min_sessions: int = 12,
    anomaly_seed: int = 20260101,
    anomaly_contamination: float = 0.15,
    now: datetime | None = None,
) -> CaptureAnalysis:
    now = now or datetime.now(UTC)
    packets, metadata = read_tcp_packets(path, max_packets=max_packets)
    tcp_sessions, dropped = reassemble(
        packets, max_sessions=max_sessions, max_bytes_per_direction=max_stream_bytes
    )

    results: list[SessionResult] = []
    all_findings: list[dict] = []

    for session in tcp_sessions:
        protocol = identify_and_analyze(session)
        client_bytes, server_bytes = tls_payloads(session, protocol)
        handshake: HandshakeAnalysis | None = None
        certificates: list[CertificateAnalysis] = []
        if client_bytes or server_bytes:
            handshake = analyze_handshake(client_bytes, server_bytes)
            if handshake.certificate_der:
                certificates = analyze_chain(
                    handshake.certificate_der, expected_hostname=handshake.sni, now=now
                )
        _refine_encryption_state(protocol, handshake)

        facts = build_facts(session, protocol, handshake, certificates)
        features = build_feature_vector(facts)
        evaluation = evaluate(ruleset, facts)

        key = f"stream-{session.stream_index}"
        findings = []
        for hit in evaluation.hits:
            findings.append(
                {
                    "rule_id": hit.rule.id,
                    "rule_version": hit.rule.version,
                    "title": hit.rule.title,
                    "description": " ".join(hit.rule.description.split()),
                    "severity": hit.rule.severity,
                    "confidence": hit.rule.confidence,
                    "status": hit.rule.status,
                    "category": hit.rule.category,
                    "standards": hit.rule.standards,
                    "remediation": " ".join(hit.rule.remediation.split()),
                    "evidence": hit.evidence,
                    "session_key": key,
                    "stream_index": session.stream_index,
                    "packet_range": [session.first_packet_index, session.last_packet_index],
                }
            )
        all_findings.extend(findings)

        results.append(
            SessionResult(
                session=session,
                protocol=protocol,
                handshake=handshake,
                certificates=certificates,
                facts=facts,
                features=features,
                findings=findings,
                skips=evaluation.skips,
            )
        )

    analysable = {
        r.key: r.features
        for r in results
        if r.facts["session"]["protocol"] != "unknown"
    }
    anomaly = detect_anomalies(
        analysable,
        min_sessions=anomaly_min_sessions,
        random_seed=anomaly_seed,
        contamination=anomaly_contamination,
    )

    limitations = _capture_limitations(metadata, results, dropped)
    score = compute_score(
        [
            {
                "rule_id": f["rule_id"],
                "title": f["title"],
                "severity": f["severity"],
                "confidence": f["confidence"],
                "status": f["status"],
                "session_id": f["session_key"],
            }
            for f in all_findings
        ],
        scoring_model,
        limitations=limitations,
    )

    return CaptureAnalysis(
        metadata=metadata,
        sessions=results,
        findings=all_findings,
        score=score,
        anomaly=anomaly,
        ruleset_version=ruleset.version,
        ruleset_hash=ruleset.content_hash,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        limitations=limitations,
        dropped_sessions=dropped,
        analyzed_at=now,
    )

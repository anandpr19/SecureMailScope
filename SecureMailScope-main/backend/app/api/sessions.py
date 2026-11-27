"""Session listing, filtering and detail."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.captures import get_capture_or_404
from app.api.errors import not_found
from app.db import get_db
from app.models import AnalysisFeature, Certificate, Finding, NetworkSession, TLSHandshake
from app.schemas import (
    AnalysisFeatureResponse,
    CertificateResponse,
    FindingResponse,
    SessionDetailResponse,
    SessionListResponse,
    SessionSummary,
    TLSHandshakeResponse,
)

router = APIRouter(tags=["sessions"])

SEVERITY_RANK = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.0}
RANK_TO_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}

SORT_COLUMNS = {
    "stream_index": NetworkSession.stream_index,
    "server_port": NetworkSession.server_port,
    "protocol": NetworkSession.protocol,
    "started_at": NetworkSession.started_at,
    "packet_count": NetworkSession.packet_count,
}


def _decorate(db: Session, rows: list[NetworkSession]) -> list[SessionSummary]:
    if not rows:
        return []
    ids = [row.id for row in rows]
    counts = dict(
        db.execute(
            select(Finding.session_id, func.count(Finding.id))
            .where(Finding.session_id.in_(ids))
            .group_by(Finding.session_id)
        ).all()
    )
    severities = dict(
        db.execute(
            select(Finding.session_id, func.max(Finding.severity_weight))
            .where(Finding.session_id.in_(ids))
            .group_by(Finding.session_id)
        ).all()
    )
    features = {
        row[0]: (row[1], row[2])
        for row in db.execute(
            select(
                AnalysisFeature.session_id,
                AnalysisFeature.anomaly_label,
                AnalysisFeature.anomaly_score,
            ).where(AnalysisFeature.session_id.in_(ids))
        ).all()
    }

    summaries = []
    for row in rows:
        summary = SessionSummary.model_validate(row)
        summary.finding_count = counts.get(row.id, 0)
        rank = severities.get(row.id)
        summary.max_severity = RANK_TO_SEVERITY.get(rank) if rank is not None else None
        handshake = row.handshake
        if handshake is not None:
            summary.negotiated_version = handshake.negotiated_version
            summary.negotiated_cipher_suite = handshake.negotiated_cipher_suite
            summary.certificate_visibility = handshake.certificate_visibility
        label_score = features.get(row.id)
        if label_score:
            summary.anomaly_label, summary.anomaly_score = label_score
        summaries.append(summary)
    return summaries


@router.get(
    "/captures/{capture_id}/sessions",
    response_model=SessionListResponse,
    summary="List and filter reconstructed sessions",
)
def list_sessions(
    capture_id: str,
    protocol: str | None = Query(default=None),
    encryption_state: str | None = Query(default=None),
    starttls_state: str | None = Query(default=None),
    server_ip: str | None = Query(default=None),
    server_port: int | None = Query(default=None, ge=0, le=65535),
    tls_version: str | None = Query(default=None),
    cipher_suite: str | None = Query(default=None),
    certificate_status: str | None = Query(
        default=None, description="Filter on the leaf certificate chain status"
    ),
    min_severity: str | None = Query(
        default=None, description="Only sessions holding a finding at or above this severity"
    ),
    anomalous_only: bool = Query(default=False),
    search: str | None = Query(default=None, description="Substring over endpoints and banner"),
    sort: str = Query(default="stream_index"),
    order: str = Query(default="asc", pattern="^(asc|desc)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> SessionListResponse:
    get_capture_or_404(db, capture_id)

    query = (
        db.query(NetworkSession)
        .options(selectinload(NetworkSession.handshake))
        .filter(NetworkSession.capture_id == capture_id)
    )
    if protocol:
        query = query.filter(NetworkSession.protocol == protocol)
    if encryption_state:
        query = query.filter(NetworkSession.encryption_state == encryption_state)
    if starttls_state:
        query = query.filter(NetworkSession.starttls_state == starttls_state)
    if server_ip:
        query = query.filter(NetworkSession.server_ip == server_ip)
    if server_port is not None:
        query = query.filter(NetworkSession.server_port == server_port)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                NetworkSession.server_ip.like(pattern),
                NetworkSession.client_ip.like(pattern),
                NetworkSession.server_banner.like(pattern),
                NetworkSession.flow_key.like(pattern),
            )
        )
    if tls_version or cipher_suite or certificate_status:
        query = query.join(TLSHandshake, TLSHandshake.session_id == NetworkSession.id)
        if tls_version:
            query = query.filter(TLSHandshake.negotiated_version == tls_version)
        if cipher_suite:
            query = query.filter(TLSHandshake.negotiated_cipher_suite == cipher_suite)
        if certificate_status:
            query = query.filter(
                TLSHandshake.id.in_(
                    select(Certificate.handshake_id).where(
                        Certificate.chain_status == certificate_status,
                        Certificate.chain_position == 0,
                    )
                )
            )
    if min_severity:
        threshold = SEVERITY_RANK.get(min_severity, 0.0)
        query = query.filter(
            NetworkSession.id.in_(
                select(Finding.session_id).where(Finding.severity_weight >= threshold)
            )
        )
    if anomalous_only:
        query = query.filter(
            NetworkSession.id.in_(
                select(AnalysisFeature.session_id).where(
                    AnalysisFeature.anomaly_label == "anomalous"
                )
            )
        )

    total = query.count()
    column = SORT_COLUMNS.get(sort, NetworkSession.stream_index)
    query = query.order_by(column.desc() if order == "desc" else column.asc())
    rows = query.offset(offset).limit(limit).all()
    return SessionListResponse(
        items=_decorate(db, rows), total=total, limit=limit, offset=offset
    )


@router.get(
    "/sessions/{session_id}",
    response_model=SessionDetailResponse,
    summary="Full detail for one session",
)
def get_session(session_id: str, db: Session = Depends(get_db)) -> SessionDetailResponse:
    row = db.get(NetworkSession, session_id)
    if row is None:
        raise not_found("Session", session_id)

    handshake = row.handshake
    certificates = []
    if handshake is not None:
        certificates = (
            db.query(Certificate)
            .filter(Certificate.handshake_id == handshake.id)
            .order_by(Certificate.chain_position)
            .all()
        )
    findings = (
        db.query(Finding)
        .filter(Finding.session_id == session_id)
        .order_by(Finding.severity_weight.desc(), Finding.rule_id)
        .all()
    )
    feature = (
        db.query(AnalysisFeature).filter(AnalysisFeature.session_id == session_id).one_or_none()
    )

    return SessionDetailResponse(
        session=_decorate(db, [row])[0],
        handshake=TLSHandshakeResponse.model_validate(handshake) if handshake else None,
        certificates=[CertificateResponse.model_validate(c) for c in certificates],
        findings=[FindingResponse.model_validate(f) for f in findings],
        timeline=row.protocol_timeline or [],
        notes=row.notes or [],
        server_banner=row.server_banner,
        capabilities=row.ehlo_capabilities or [],
        auth_mechanisms=row.auth_mechanisms or [],
        feature=AnalysisFeatureResponse.model_validate(feature) if feature else None,
    )

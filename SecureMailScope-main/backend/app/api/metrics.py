"""Capture-level summary metrics for the dashboard."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session, selectinload

from app.api.captures import get_capture_or_404, to_summary
from app.db import get_db
from app.models import Certificate, Finding, NetworkSession
from app.schemas import CountEntry, FindingResponse, MetricsResponse

router = APIRouter(tags=["metrics"])

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
STATUS_ORDER = ["confirmed", "suspicious", "informational"]


def _tally(values, *, order: list[str] | None = None) -> list[CountEntry]:
    counts: dict[str, int] = {}
    for value in values:
        key = str(value) if value is not None else "unknown"
        counts[key] = counts.get(key, 0) + 1
    if order:
        items = [(key, counts.get(key, 0)) for key in order]
        items += sorted(
            ((k, v) for k, v in counts.items() if k not in order), key=lambda kv: -kv[1]
        )
    else:
        items = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [CountEntry(key=key, count=count) for key, count in items]


@router.get(
    "/captures/{capture_id}/metrics",
    response_model=MetricsResponse,
    summary="Dashboard summary metrics for one capture",
)
def capture_metrics(capture_id: str, db: Session = Depends(get_db)) -> MetricsResponse:
    capture = get_capture_or_404(db, capture_id)
    sessions = (
        db.query(NetworkSession)
        .options(selectinload(NetworkSession.handshake))
        .filter(NetworkSession.capture_id == capture_id)
        .order_by(NetworkSession.stream_index)
        .all()
    )
    findings = db.query(Finding).filter(Finding.capture_id == capture_id).all()
    handshake_ids = [s.handshake.id for s in sessions if s.handshake]
    certificates = (
        db.query(Certificate).filter(Certificate.handshake_id.in_(handshake_ids)).all()
        if handshake_ids
        else []
    )

    top = sorted(
        findings,
        key=lambda f: (
            -f.severity_weight,
            {"confirmed": 0, "suspicious": 1, "informational": 2}.get(f.status, 3),
            f.rule_id,
        ),
    )[:10]

    return MetricsResponse(
        capture=to_summary(db, capture),
        posture_score=capture.posture_score,
        risk_classification=capture.risk_classification,
        scoring=capture.scoring_detail,
        anomaly=capture.anomaly_detail,
        severity_distribution=_tally((f.severity for f in findings), order=SEVERITY_ORDER),
        status_distribution=_tally((f.status for f in findings), order=STATUS_ORDER),
        protocol_distribution=_tally(s.protocol for s in sessions),
        encryption_distribution=_tally(s.encryption_state for s in sessions),
        tls_version_distribution=_tally(
            s.handshake.negotiated_version if s.handshake else None for s in sessions
        ),
        cipher_distribution=_tally(
            s.handshake.negotiated_cipher_suite if s.handshake else None for s in sessions
        ),
        certificate_status_distribution=_tally(c.chain_status for c in certificates),
        top_findings=[FindingResponse.model_validate(f) for f in top],
        limitations=capture.analysis_limitations or [],
        ruleset_version=capture.rule_set.version if capture.rule_set else None,
        feature_schema_version=capture.feature_schema_version,
        tool_version=capture.tool_version,
    )

"""Finding listing and filtering."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.captures import get_capture_or_404
from app.api.errors import not_found
from app.db import get_db
from app.models import Finding, NetworkSession
from app.schemas import FindingListResponse, FindingResponse

router = APIRouter(tags=["findings"])

SEVERITY_RANK = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.0}


@router.get(
    "/captures/{capture_id}/findings",
    response_model=FindingListResponse,
    summary="List and filter findings",
)
def list_findings(
    capture_id: str,
    severity: list[str] | None = Query(default=None),
    min_severity: str | None = Query(default=None),
    status_filter: list[str] | None = Query(default=None, alias="status"),
    confidence: list[str] | None = Query(default=None),
    category: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    server_ip: str | None = Query(default=None),
    server_port: int | None = Query(default=None, ge=0, le=65535),
    session_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> FindingListResponse:
    get_capture_or_404(db, capture_id)
    query = db.query(Finding).filter(Finding.capture_id == capture_id)

    if severity:
        query = query.filter(Finding.severity.in_(severity))
    if min_severity:
        query = query.filter(Finding.severity_weight >= SEVERITY_RANK.get(min_severity, 0.0))
    if status_filter:
        query = query.filter(Finding.status.in_(status_filter))
    if confidence:
        query = query.filter(Finding.confidence.in_(confidence))
    if category:
        query = query.filter(Finding.category == category)
    if rule_id:
        query = query.filter(Finding.rule_id == rule_id)
    if session_id:
        query = query.filter(Finding.session_id == session_id)
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Finding.title.like(pattern),
                Finding.rule_id.like(pattern),
                Finding.description.like(pattern),
            )
        )
    if protocol or server_ip or server_port is not None:
        subquery = select(NetworkSession.id).where(NetworkSession.capture_id == capture_id)
        if protocol:
            subquery = subquery.where(NetworkSession.protocol == protocol)
        if server_ip:
            subquery = subquery.where(NetworkSession.server_ip == server_ip)
        if server_port is not None:
            subquery = subquery.where(NetworkSession.server_port == server_port)
        query = query.filter(Finding.session_id.in_(subquery))

    total = query.count()
    rows = (
        query.order_by(Finding.severity_weight.desc(), Finding.rule_id)
        .offset(offset)
        .limit(limit)
        .all()
    )
    return FindingListResponse(
        items=[FindingResponse.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingResponse, summary="Get one finding")
def get_finding(finding_id: str, db: Session = Depends(get_db)) -> FindingResponse:
    row = db.get(Finding, finding_id)
    if row is None:
        raise not_found("Finding", finding_id)
    return FindingResponse.model_validate(row)

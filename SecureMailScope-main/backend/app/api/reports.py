"""Report generation and export in JSON, HTML and PDF."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.captures import get_capture_or_404
from app.api.errors import ApiError
from app.config import get_settings
from app.db import get_db
from app.models import ReportArtifact
from app.reports.builder import build_report
from app.reports.html_report import render_html
from app.reports.pdf_report import render_pdf
from app.schemas import ReportArtifactResponse
from app.utils.storage import resolve_within

router = APIRouter(prefix="/captures/{capture_id}/report", tags=["reports"])

MEDIA_TYPES = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
}


def _safe_stem(capture) -> str:
    return f"securemailscope-{capture.id}"


def _record_artifact(db: Session, capture, fmt: str, payload: bytes) -> ReportArtifact:
    settings = get_settings()
    settings.ensure_directories()
    filename = f"{_safe_stem(capture)}.{fmt}"
    path = resolve_within(settings.report_dir, filename)
    path.write_bytes(payload)

    artifact = (
        db.query(ReportArtifact)
        .filter(ReportArtifact.capture_id == capture.id, ReportArtifact.format == fmt)
        .one_or_none()
    )
    if artifact is None:
        artifact = ReportArtifact(capture_id=capture.id, format=fmt, filename=filename)
        db.add(artifact)
    artifact.size_bytes = len(payload)
    artifact.sha256 = hashlib.sha256(payload).hexdigest()
    artifact.generated_at = datetime.now(UTC)
    db.commit()
    db.refresh(artifact)
    return artifact


@router.get(
    ".{fmt}",
    summary="Export the forensic report",
    responses={
        200: {"content": {"application/json": {}, "text/html": {}, "application/pdf": {}}},
        409: {"description": "Analysis has not completed for this capture"},
    },
)
def export_report(
    capture_id: str,
    fmt: str,
    download: bool = Query(default=False, description="Send a Content-Disposition attachment"),
    db: Session = Depends(get_db),
) -> Response:
    fmt = fmt.lower()
    if fmt not in MEDIA_TYPES:
        raise ApiError(
            400,
            "unsupported_format",
            f"Report format '{fmt}' is not supported",
            "supported formats: json, html, pdf",
        )
    capture = get_capture_or_404(db, capture_id)
    if capture.posture_score is None:
        raise ApiError(
            409,
            "analysis_incomplete",
            "Analysis has not completed for this capture",
            "poll the job status until it reports 'completed', then export again",
        )

    report = build_report(db, capture)
    if fmt == "json":
        payload = json.dumps(report, indent=2, sort_keys=False, default=str).encode("utf-8")
    elif fmt == "html":
        payload = render_html(report).encode("utf-8")
    else:
        payload = render_pdf(report)

    _record_artifact(db, capture, fmt, payload)

    headers = {"X-Report-Schema-Version": report["report_schema_version"]}
    if download or fmt == "pdf":
        headers["Content-Disposition"] = (
            f'attachment; filename="{_safe_stem(capture)}.{fmt}"'
        )
    if fmt == "html":
        headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'"
        )
        headers["X-Content-Type-Options"] = "nosniff"
    return Response(content=payload, media_type=MEDIA_TYPES[fmt], headers=headers)


@router.get(
    "s",
    response_model=list[ReportArtifactResponse],
    summary="List previously generated report artefacts",
)
def list_artifacts(capture_id: str, db: Session = Depends(get_db)):
    capture = get_capture_or_404(db, capture_id)
    rows = (
        db.query(ReportArtifact)
        .filter(ReportArtifact.capture_id == capture.id)
        .order_by(ReportArtifact.format)
        .all()
    )
    return [ReportArtifactResponse.model_validate(row) for row in rows]

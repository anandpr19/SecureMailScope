"""Capture upload, listing, job status and deletion."""

from __future__ import annotations

from contextlib import suppress
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, Form, Query, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analysis.pcap_reader import sniff_format
from app.api.errors import ApiError, not_found
from app.config import get_settings
from app.db import get_db
from app.models import AnalysisJob, Capture, Finding, NetworkSession
from app.schemas import (
    AnalysisJobResponse,
    CaptureListResponse,
    CaptureSummary,
    UploadResponse,
)
from app.utils.storage import (
    UploadRejected,
    random_stored_name,
    resolve_within,
    sanitize_display_name,
    stream_to_file,
    validate_extension,
)
from app.worker.queue import enqueue

router = APIRouter(prefix="/captures", tags=["captures"])

READ_CHUNK = 1 << 20


def _counts(db: Session, capture_ids: list[str]) -> tuple[dict[str, int], dict[str, int]]:
    if not capture_ids:
        return {}, {}
    sessions = dict(
        db.execute(
            select(NetworkSession.capture_id, func.count(NetworkSession.id))
            .where(NetworkSession.capture_id.in_(capture_ids))
            .group_by(NetworkSession.capture_id)
        ).all()
    )
    findings = dict(
        db.execute(
            select(Finding.capture_id, func.count(Finding.id))
            .where(Finding.capture_id.in_(capture_ids))
            .group_by(Finding.capture_id)
        ).all()
    )
    return sessions, findings


def _latest_job(db: Session, capture_id: str) -> AnalysisJob | None:
    return (
        db.query(AnalysisJob)
        .filter(AnalysisJob.capture_id == capture_id)
        .order_by(AnalysisJob.created_at.desc())
        .first()
    )


def to_summary(db: Session, capture: Capture) -> CaptureSummary:
    sessions, findings = _counts(db, [capture.id])
    summary = CaptureSummary.model_validate(capture)
    summary.session_count = sessions.get(capture.id, 0)
    summary.finding_count = findings.get(capture.id, 0)
    job = _latest_job(db, capture.id)
    summary.latest_job = AnalysisJobResponse.model_validate(job) if job else None
    return summary


def get_capture_or_404(db: Session, capture_id: str) -> Capture:
    capture = db.get(Capture, capture_id)
    if capture is None or capture.deleted_at is not None:
        raise not_found("Capture", capture_id)
    return capture


@router.post(
    "",
    response_model=UploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a capture and create an analysis job",
)
def create_analysis(
    file: UploadFile = File(..., description="A .pcap or .pcapng capture file"),
    case_reference: str | None = Form(default=None, max_length=128),
    notes: str | None = Form(default=None, max_length=2000),
    db: Session = Depends(get_db),
) -> UploadResponse:
    settings = get_settings()
    settings.ensure_directories()

    display_name = sanitize_display_name(file.filename or "capture.pcap")
    extension = validate_extension(display_name, settings.allowed_extensions)
    stored_name = random_stored_name(extension)
    destination = resolve_within(settings.storage_dir, stored_name)

    def chunks():
        while block := file.file.read(READ_CHUNK):
            yield block

    size, sha256 = stream_to_file(chunks(), destination, max_bytes=settings.max_upload_bytes)

    try:
        sniff_format(destination)
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    existing = (
        db.query(Capture)
        .filter(Capture.sha256 == sha256, Capture.deleted_at.is_(None))
        .order_by(Capture.created_at.asc())
        .first()
    )
    if existing is not None:
        destination.unlink(missing_ok=True)
        job = _latest_job(db, existing.id)
        if job is None:  # pragma: no cover - defensive
            job = AnalysisJob(capture_id=existing.id, status="queued")
            db.add(job)
            db.commit()
        return UploadResponse(
            capture=to_summary(db, existing),
            job=AnalysisJobResponse.model_validate(job),
            duplicate_of=existing.id,
        )

    capture = Capture(
        original_filename=display_name,
        stored_filename=stored_name,
        sha256=sha256,
        size_bytes=size,
        case_reference=sanitize_display_name(case_reference) if case_reference else None,
        notes=notes[:2000] if notes else None,
    )
    db.add(capture)
    db.flush()

    job = AnalysisJob(capture_id=capture.id, status="queued", stage="queued")
    db.add(job)
    db.commit()

    backend, external_id = enqueue(job.id)
    db.refresh(job)
    job.backend = backend
    job.external_job_id = external_id
    db.commit()
    db.refresh(capture)

    return UploadResponse(
        capture=to_summary(db, capture),
        job=AnalysisJobResponse.model_validate(job),
        duplicate_of=None,
    )


@router.get("", response_model=CaptureListResponse, summary="List captures")
def list_captures(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    case_reference: str | None = Query(default=None),
    risk_classification: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> CaptureListResponse:
    query = db.query(Capture).filter(Capture.deleted_at.is_(None))
    if case_reference:
        query = query.filter(Capture.case_reference == case_reference)
    if risk_classification:
        query = query.filter(Capture.risk_classification == risk_classification)
    total = query.count()
    rows = query.order_by(Capture.created_at.desc()).offset(offset).limit(limit).all()

    session_counts, finding_counts = _counts(db, [row.id for row in rows])
    items = []
    for row in rows:
        summary = CaptureSummary.model_validate(row)
        summary.session_count = session_counts.get(row.id, 0)
        summary.finding_count = finding_counts.get(row.id, 0)
        job = _latest_job(db, row.id)
        summary.latest_job = AnalysisJobResponse.model_validate(job) if job else None
        items.append(summary)
    return CaptureListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{capture_id}", response_model=CaptureSummary, summary="Get one capture")
def get_capture(capture_id: str, db: Session = Depends(get_db)) -> CaptureSummary:
    return to_summary(db, get_capture_or_404(db, capture_id))


@router.post(
    "/{capture_id}/reanalyze",
    response_model=AnalysisJobResponse,
    summary="Re-run analysis with the current rule set",
)
def reanalyze(capture_id: str, db: Session = Depends(get_db)) -> AnalysisJobResponse:
    capture = get_capture_or_404(db, capture_id)
    path = resolve_within(get_settings().storage_dir, capture.stored_filename)
    if not path.is_file():
        raise ApiError(
            409,
            "capture_file_missing",
            "The stored capture file is no longer on disk",
            "it may have been removed by the retention policy; re-upload the capture",
        )
    job = AnalysisJob(capture_id=capture.id, status="queued", stage="queued")
    db.add(job)
    db.commit()
    backend, external_id = enqueue(job.id)
    db.refresh(job)
    job.backend = backend
    job.external_job_id = external_id
    db.commit()
    db.refresh(job)
    return AnalysisJobResponse.model_validate(job)


@router.delete(
    "/{capture_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a capture and every artefact derived from it",
)
def delete_capture(capture_id: str, db: Session = Depends(get_db)) -> Response:
    settings = get_settings()
    capture = get_capture_or_404(db, capture_id)

    path = resolve_within(settings.storage_dir, capture.stored_filename)
    path.unlink(missing_ok=True)
    for artifact in capture.reports:
        with suppress(UploadRejected):
            resolve_within(settings.report_dir, artifact.filename).unlink(missing_ok=True)

    capture.deleted_at = datetime.now(UTC)
    db.delete(capture)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

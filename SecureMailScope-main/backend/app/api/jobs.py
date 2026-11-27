"""Analysis job status."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.errors import not_found
from app.db import get_db
from app.models import AnalysisJob
from app.schemas import AnalysisJobResponse

router = APIRouter(prefix="/jobs", tags=["jobs"])


@router.get("/{job_id}", response_model=AnalysisJobResponse, summary="Get job status")
def get_job(job_id: str, db: Session = Depends(get_db)) -> AnalysisJobResponse:
    job = db.get(AnalysisJob, job_id)
    if job is None:
        raise not_found("Analysis job", job_id)
    return AnalysisJobResponse.model_validate(job)


@router.get("", response_model=list[AnalysisJobResponse], summary="List jobs")
def list_jobs(
    capture_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[AnalysisJobResponse]:
    query = db.query(AnalysisJob)
    if capture_id:
        query = query.filter(AnalysisJob.capture_id == capture_id)
    if status_filter:
        query = query.filter(AnalysisJob.status == status_filter)
    rows = query.order_by(AnalysisJob.created_at.desc()).limit(limit).all()
    return [AnalysisJobResponse.model_validate(row) for row in rows]

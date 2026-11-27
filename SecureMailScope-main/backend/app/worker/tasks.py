"""The analysis task itself, callable inline or from an RQ worker."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

from app.analysis.errors import AnalysisError
from app.analysis.pipeline import analyze_capture
from app.config import get_settings
from app.db import session_scope
from app.models import AnalysisJob, Capture
from app.services.persistence import persist_analysis
from app.services.ruleset import get_ruleset, get_scoring_model
from app.utils.storage import resolve_within

logger = logging.getLogger(__name__)


def _set_stage(job: AnalysisJob, stage: str, progress: float) -> None:
    job.stage = stage
    job.progress = progress


def run_analysis_job(job_id: str) -> str:
    """Execute one analysis job. Returns the terminal status."""
    settings = get_settings()

    with session_scope() as db:
        job = db.get(AnalysisJob, job_id)
        if job is None:
            logger.warning("analysis job %s no longer exists", job_id)
            return "missing"
        if job.status in ("completed", "failed"):
            return job.status
        job.status = "processing"
        job.started_at = datetime.now(UTC)
        _set_stage(job, "reading_capture", 0.05)
        capture_id = job.capture_id
        stored_filename = db.get(Capture, capture_id).stored_filename

    try:
        path = resolve_within(settings.storage_dir, stored_filename)
        if not path.is_file():
            raise AnalysisError(
                "Stored capture file is missing from disk",
                detail=f"expected {stored_filename} in the configured storage directory",
            )

        ruleset = get_ruleset(settings.rules_dir)
        scoring_model = get_scoring_model(settings.rules_dir)

        with session_scope() as db:
            job = db.get(AnalysisJob, job_id)
            _set_stage(job, "analyzing", 0.35)

        analysis = analyze_capture(
            path,
            ruleset,
            scoring_model,
            max_packets=settings.max_packets_per_capture,
            max_sessions=settings.max_sessions_per_capture,
            max_stream_bytes=settings.max_stream_bytes_per_direction,
            anomaly_min_sessions=settings.anomaly_min_sessions,
            anomaly_seed=settings.anomaly_random_seed,
            anomaly_contamination=settings.anomaly_contamination,
        )

        with session_scope() as db:
            job = db.get(AnalysisJob, job_id)
            _set_stage(job, "persisting", 0.8)
            capture = db.get(Capture, capture_id)
            persist_analysis(
                db,
                capture,
                analysis,
                ruleset,
                retention_days=settings.capture_retention_days,
                tool_version=settings.tool_version,
            )
            job.status = "completed"
            job.stage = "completed"
            job.progress = 1.0
            job.finished_at = datetime.now(UTC)
        return "completed"

    except AnalysisError as exc:
        logger.info("analysis job %s failed: %s", job_id, exc.message)
        with session_scope() as db:
            job = db.get(AnalysisJob, job_id)
            if job is not None:
                job.status = "failed"
                job.stage = "failed"
                job.error_code = exc.code
                job.error_message = f"{exc.message}{f' ({exc.detail})' if exc.detail else ''}"
                job.finished_at = datetime.now(UTC)
        return "failed"

    except Exception as exc:  # noqa: BLE001
        logger.exception("analysis job %s raised an unexpected error", job_id)
        with session_scope() as db:
            job = db.get(AnalysisJob, job_id)
            if job is not None:
                job.status = "failed"
                job.stage = "failed"
                job.error_code = "internal_error"
                job.error_message = f"{type(exc).__name__}: {exc}"
                job.finished_at = datetime.now(UTC)
        return "failed"


def resolve_report_path(filename: str) -> Path:
    return resolve_within(get_settings().report_dir, filename)

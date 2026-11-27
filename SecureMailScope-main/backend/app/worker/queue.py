"""Job dispatch with two interchangeable backends.

``inline``  runs the analysis in-process. Used for tests, the smoke test and
            any local run without Redis.
``rq``      enqueues onto Redis for a separate ``python -m app.worker.main``
            worker process.

The API behaves identically either way; only the moment the work happens
changes, which the job's ``backend`` field records.
"""

from __future__ import annotations

import logging

from app.config import get_settings
from app.worker.tasks import run_analysis_job

logger = logging.getLogger(__name__)


class QueueUnavailable(RuntimeError):
    pass


def _redis_queue():
    from redis import Redis
    from rq import Queue

    settings = get_settings()
    connection = Redis.from_url(settings.redis_url)
    return Queue(settings.rq_queue_name, connection=connection)


def enqueue(job_id: str) -> tuple[str, str | None]:
    """Dispatch ``job_id``. Returns ``(backend_used, external_job_id)``."""
    settings = get_settings()
    if settings.job_backend == "rq":
        try:
            queue = _redis_queue()
            enqueued = queue.enqueue(
                "app.worker.tasks.run_analysis_job",
                job_id,
                job_timeout=settings.job_timeout_seconds,
                result_ttl=86400,
            )
            return "rq", enqueued.id
        except Exception as exc:  # noqa: BLE001
            logger.warning("redis queue unavailable (%s); running analysis inline", exc)
    run_analysis_job(job_id)
    return "inline", None


def queue_health() -> tuple[bool, str]:
    settings = get_settings()
    if settings.job_backend != "rq":
        return True, "inline backend: analysis runs in-process"
    try:
        queue = _redis_queue()
        queue.connection.ping()
        return True, f"redis reachable, {queue.count} job(s) queued"
    except Exception as exc:  # noqa: BLE001
        return False, f"redis unreachable: {exc}"

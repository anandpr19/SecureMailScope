"""RQ worker entry point.

Run this alongside the API when ``SMS_JOB_BACKEND=rq``:

    python -m app.worker.main

Not needed for the default ``inline`` backend, which analyses in-process.
"""

from __future__ import annotations

import logging

from redis import Redis
from rq import Queue, Worker

from app.config import get_settings

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s"
)


def main() -> None:
    settings = get_settings()
    settings.ensure_directories()
    connection = Redis.from_url(settings.redis_url)
    queue = Queue(settings.rq_queue_name, connection=connection)
    logging.getLogger("securemailscope.worker").info(
        "worker listening on '%s' at %s", settings.rq_queue_name, settings.redis_url
    )
    Worker([queue], connection=connection).work(with_scheduler=False)


if __name__ == "__main__":
    main()

"""FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import captures, findings, health, jobs, metrics, reports, sessions
from app.api.errors import register_exception_handlers
from app.config import get_settings

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s"
)
logger = logging.getLogger("securemailscope")

DESCRIPTION = """
Passive network-forensics analysis of email-protocol cryptographic posture.

Analyses uploaded PCAP/PCAPNG captures containing SMTP, IMAP and POP3 traffic:
reconstructs TCP sessions, identifies protocols by behaviour, replays the
STARTTLS/STLS state machines, parses observable TLS handshakes and
certificates, evaluates a configurable YAML rule set, and produces a
reproducible cryptographic posture score with JSON, HTML and PDF reports.

**Boundaries.** The service performs no live capture, opens no outbound
connection, decrypts nothing, and sends no telemetry. Fields that cannot be
observed passively are reported as `unavailable`, `inconclusive` or
`requires_keylog` - never inferred.
"""

TAGS = [
    {"name": "health", "description": "Liveness, readiness and version introspection."},
    {"name": "captures", "description": "Upload, list, re-analyse and delete captures."},
    {"name": "jobs", "description": "Analysis job lifecycle."},
    {"name": "sessions", "description": "Reconstructed TCP sessions and their TLS detail."},
    {"name": "findings", "description": "Rule-engine findings with evidence."},
    {"name": "metrics", "description": "Dashboard summary metrics."},
    {"name": "reports", "description": "JSON, HTML and PDF forensic report exports."},
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.ensure_directories()
    logger.info(
        "%s %s starting - job backend=%s, rules=%s",
        settings.app_name,
        settings.tool_version,
        settings.job_backend,
        settings.rules_dir,
    )
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.tool_version,
        description=DESCRIPTION,
        openapi_tags=TAGS,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition", "X-Report-Schema-Version"],
    )
    register_exception_handlers(app)

    for router in (
        health.router,
        captures.router,
        jobs.router,
        sessions.router,
        findings.router,
        metrics.router,
        reports.router,
    ):
        app.include_router(router, prefix="/api/v1")
    return app


app = create_app()

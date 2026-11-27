"""Health, readiness and introspection endpoints."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from app.analysis.ml.features import (
    FEATURE_SCHEMA_VERSION,
    schema_documentation,
)
from app.config import get_settings
from app.db import get_engine
from app.schemas import (
    FeatureSchemaResponse,
    HealthResponse,
    ReadinessCheck,
    ReadinessResponse,
    RuleSetResponse,
    RuleSummary,
)
from app.services.ruleset import get_ruleset, get_scoring_model
from app.worker.queue import queue_health

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse, summary="Liveness probe")
def health() -> HealthResponse:
    settings = get_settings()
    return HealthResponse(status="ok", service=settings.app_name, version=settings.tool_version)


@router.get("/ready", response_model=ReadinessResponse, summary="Readiness probe")
def ready() -> ReadinessResponse:
    settings = get_settings()
    checks: list[ReadinessCheck] = []

    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        checks.append(ReadinessCheck(name="database", ok=True, detail="reachable"))
    except Exception as exc:  # noqa: BLE001
        checks.append(ReadinessCheck(name="database", ok=False, detail=str(exc)))

    queue_ok, queue_detail = queue_health()
    checks.append(ReadinessCheck(name="job_queue", ok=queue_ok, detail=queue_detail))

    ruleset_version = ruleset_hash = None
    try:
        ruleset = get_ruleset(settings.rules_dir)
        ruleset_version, ruleset_hash = ruleset.version, ruleset.content_hash
        checks.append(
            ReadinessCheck(name="ruleset", ok=True, detail=f"{len(ruleset.rules)} rules loaded")
        )
    except Exception as exc:  # noqa: BLE001
        checks.append(ReadinessCheck(name="ruleset", ok=False, detail=str(exc)))

    for name, directory in (("storage", settings.storage_dir), ("reports", settings.report_dir)):
        try:
            directory.mkdir(parents=True, exist_ok=True)
            writable = directory.is_dir()
            checks.append(
                ReadinessCheck(name=name, ok=writable, detail=str(directory))
            )
        except OSError as exc:
            checks.append(ReadinessCheck(name=name, ok=False, detail=str(exc)))

    scoring = get_scoring_model(settings.rules_dir)
    return ReadinessResponse(
        status="ready" if all(c.ok for c in checks) else "degraded",
        checks=checks,
        tool_version=settings.tool_version,
        ruleset_version=ruleset_version,
        ruleset_hash=ruleset_hash,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        scoring_model_version=str(scoring.get("model_version")),
        capabilities={
            "live_capture": False,
            "tls_decryption": False,
            "keylog_decryption": settings.enable_keylog_decryption,
            "tshark_integration": settings.enable_tshark,
            "external_telemetry": False,
        },
    )


@router.get("/rules", response_model=RuleSetResponse, summary="Active rule set")
def rules() -> RuleSetResponse:
    ruleset = get_ruleset(get_settings().rules_dir)
    return RuleSetResponse(
        version=ruleset.version,
        effective_date=ruleset.effective_date,
        content_hash=ruleset.content_hash,
        rule_count=len(ruleset.rules),
        sources=ruleset.sources,
        standards_baseline=ruleset.standards_baseline,
        notes=ruleset.notes,
        rules=[RuleSummary(**rule.as_dict()) for rule in ruleset.rules],
    )


@router.get(
    "/feature-schema",
    response_model=FeatureSchemaResponse,
    summary="Anomaly-detection feature schema",
)
def feature_schema() -> FeatureSchemaResponse:
    settings = get_settings()
    return FeatureSchemaResponse(
        version=FEATURE_SCHEMA_VERSION,
        features=schema_documentation(),
        model="IsolationForest",
        random_seed=settings.anomaly_random_seed,
        min_sessions=settings.anomaly_min_sessions,
        contamination=settings.anomaly_contamination,
    )

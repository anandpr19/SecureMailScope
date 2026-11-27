"""Shared pytest fixtures.

Tests run against SQLite and the inline job backend, so the whole suite works
with no PostgreSQL server, no Redis and no network access.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
FIXTURE_DIR = REPO_ROOT / "fixtures" / "generated"

for path in (str(BACKEND_ROOT), str(REPO_ROOT / "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)


@pytest.fixture(scope="session", autouse=True)
def _environment(tmp_path_factory):
    """Point the application at throwaway directories and an on-disk SQLite DB."""
    root = tmp_path_factory.mktemp("securemailscope")
    os.environ["SMS_STORAGE_DIR"] = str(root / "captures")
    os.environ["SMS_REPORT_DIR"] = str(root / "reports")
    os.environ["SMS_RULES_DIR"] = str(REPO_ROOT / "rules")
    os.environ["SMS_DATABASE_URL"] = f"sqlite+pysqlite:///{root / 'test.db'}"
    os.environ["SMS_JOB_BACKEND"] = "inline"

    from app.config import get_settings

    get_settings.cache_clear()
    settings = get_settings()
    settings.ensure_directories()

    from app import db as db_module
    from app.models import Base

    db_module.configure(settings.database_url)
    Base.metadata.create_all(db_module.get_engine())
    yield settings


@pytest.fixture(scope="session")
def fixture_dir() -> Path:
    if not FIXTURE_DIR.is_dir() or not any(FIXTURE_DIR.glob("*.pcap")):
        pytest.skip(
            "synthetic fixtures are missing; run `python scripts/generate_fixtures.py` first"
        )
    return FIXTURE_DIR


@pytest.fixture(scope="session")
def ruleset():
    from app.analysis.rules.loader import load_ruleset

    return load_ruleset(REPO_ROOT / "rules")


@pytest.fixture(scope="session")
def scoring_model():
    from app.analysis.scoring import load_scoring_model

    return load_scoring_model(REPO_ROOT / "rules")


@pytest.fixture
def analyze(fixture_dir, ruleset, scoring_model):
    """Run the full pipeline over a named fixture."""
    from app.analysis.pipeline import analyze_capture

    def _run(name: str, **kwargs):
        return analyze_capture(
            fixture_dir / f"{name}.pcap", ruleset, scoring_model, **kwargs
        )

    return _run


@pytest.fixture
def first_session(analyze):
    def _run(name: str):
        result = analyze(name)
        assert result.sessions, f"fixture {name} produced no sessions"
        return result.sessions[0]

    return _run


@pytest.fixture(scope="session")
def client(_environment):
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client


def rule_ids(container) -> set[str]:
    """Collect rule ids from a pipeline result or a session result."""
    findings = getattr(container, "findings", container)
    return {f["rule_id"] for f in findings}

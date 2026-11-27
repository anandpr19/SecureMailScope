"""Rule-set and scoring-model loading with content-hash caching."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from sqlalchemy.orm import Session

from app.analysis.rules.loader import RuleSet, load_ruleset
from app.analysis.scoring import load_scoring_model
from app.config import get_settings
from app.models import RuleSetVersion


@lru_cache(maxsize=4)
def _cached_ruleset(rules_dir: str, mtime_signature: str) -> RuleSet:
    return load_ruleset(Path(rules_dir))


def _signature(rules_dir: Path) -> str:
    parts = sorted(
        f"{p.name}:{p.stat().st_mtime_ns}:{p.stat().st_size}"
        for p in rules_dir.glob("*.yaml")
    )
    return "|".join(parts)


def get_ruleset(rules_dir: Path | None = None) -> RuleSet:
    """Load the rule set, re-reading automatically when a YAML file changes."""
    directory = Path(rules_dir or get_settings().rules_dir)
    return _cached_ruleset(str(directory), _signature(directory))


def get_scoring_model(rules_dir: Path | None = None) -> dict:
    return load_scoring_model(Path(rules_dir or get_settings().rules_dir))


def record_ruleset_version(db: Session, ruleset: RuleSet) -> RuleSetVersion:
    """Persist (or fetch) the row describing this exact rule-set content."""
    existing = (
        db.query(RuleSetVersion)
        .filter(RuleSetVersion.content_hash == ruleset.content_hash)
        .one_or_none()
    )
    if existing is not None:
        return existing
    row = RuleSetVersion(
        version=ruleset.version,
        effective_date=ruleset.effective_date,
        content_hash=ruleset.content_hash,
        rule_count=len(ruleset.rules),
        sources=ruleset.sources,
    )
    db.add(row)
    db.flush()
    return row

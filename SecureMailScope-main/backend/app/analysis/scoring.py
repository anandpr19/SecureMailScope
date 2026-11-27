"""Cryptographic posture scoring.

Deterministic and fully explainable: the score is base 100 minus a bounded sum
of per-rule deductions, and every contribution is returned alongside it. The
anomaly detector never influences this number - an unsupervised signal is not
evidence, and mixing the two would make the score unauditable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_MODEL: dict[str, Any] = {
    "model_version": "1.1.0",
    "base_score": 100,
    "severity_weights": {"critical": 30.0, "high": 18.0, "medium": 8.0, "low": 3.0, "info": 0.0},
    "confidence_multipliers": {"high": 1.0, "medium": 0.7, "low": 0.4},
    "status_multipliers": {"confirmed": 1.0, "suspicious": 0.6, "informational": 0.0},
    "repetition": {"per_additional_session": 0.10, "max_multiplier": 1.5},
    "max_total_penalty": 100,
    "risk_bands": [
        {"min_score": 90, "label": "minimal"},
        {"min_score": 75, "label": "low"},
        {"min_score": 50, "label": "moderate"},
        {"min_score": 25, "label": "high"},
        {"min_score": 0, "label": "critical"},
    ],
}


@dataclass(slots=True)
class Contribution:
    rule_id: str
    title: str
    severity: str
    confidence: str
    status: str
    sessions_affected: int
    base_weight: float
    confidence_multiplier: float
    status_multiplier: float
    repetition_multiplier: float
    penalty: float

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "status": self.status,
            "sessions_affected": self.sessions_affected,
            "base_weight": round(self.base_weight, 3),
            "confidence_multiplier": self.confidence_multiplier,
            "status_multiplier": self.status_multiplier,
            "repetition_multiplier": round(self.repetition_multiplier, 3),
            "penalty": round(self.penalty, 3),
        }


@dataclass(slots=True)
class ScoreResult:
    score: float
    classification: str
    model_version: str
    total_penalty: float
    capped: bool
    contributions: list[Contribution] = field(default_factory=list)
    severity_counts: dict[str, int] = field(default_factory=dict)
    status_counts: dict[str, int] = field(default_factory=dict)
    model: dict = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "classification": self.classification,
            "model_version": self.model_version,
            "total_penalty": round(self.total_penalty, 3),
            "penalty_capped": self.capped,
            "base_score": self.model.get("base_score", 100),
            "severity_counts": self.severity_counts,
            "status_counts": self.status_counts,
            "contributions": [c.as_dict() for c in self.contributions],
            "weights": {
                "severity": self.model.get("severity_weights"),
                "confidence": self.model.get("confidence_multipliers"),
                "status": self.model.get("status_multipliers"),
                "repetition": self.model.get("repetition"),
            },
            "limitations": self.limitations,
        }


def load_scoring_model(rules_dir: Path) -> dict:
    path = Path(rules_dir) / "scoring.yaml"
    if not path.is_file():
        return dict(DEFAULT_MODEL)
    loaded = yaml.safe_load(path.read_text()) or {}
    model = dict(DEFAULT_MODEL)
    model.update(loaded)
    return model


def classify(score: float, model: dict) -> str:
    bands = sorted(model["risk_bands"], key=lambda b: -b["min_score"])
    for band in bands:
        if score >= band["min_score"]:
            return band["label"]
    return bands[-1]["label"]


def compute_score(
    findings: list[dict],
    model: dict,
    *,
    limitations: list[str] | None = None,
) -> ScoreResult:
    """Score a capture from its findings.

    ``findings`` entries need ``rule_id``, ``title``, ``severity``,
    ``confidence``, ``status`` and ``session_id`` (``None`` for capture-level).
    """
    severity_weights = model["severity_weights"]
    confidence_multipliers = model["confidence_multipliers"]
    status_multipliers = model["status_multipliers"]
    repetition = model["repetition"]

    grouped: dict[str, dict] = {}
    severity_counts: dict[str, int] = {}
    status_counts: dict[str, int] = {}

    for finding in findings:
        rule_id = finding["rule_id"]
        severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1
        status_counts[finding["status"]] = status_counts.get(finding["status"], 0) + 1
        entry = grouped.setdefault(
            rule_id,
            {
                "title": finding["title"],
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "status": finding["status"],
                "sessions": set(),
            },
        )
        entry["sessions"].add(finding.get("session_id") or f"__capture__:{rule_id}")

    contributions: list[Contribution] = []
    for rule_id, entry in grouped.items():
        base = float(severity_weights.get(entry["severity"], 0.0))
        conf = float(confidence_multipliers.get(entry["confidence"], 1.0))
        status = float(status_multipliers.get(entry["status"], 1.0))
        count = len(entry["sessions"])
        rep = min(
            float(repetition["max_multiplier"]),
            1.0 + float(repetition["per_additional_session"]) * (count - 1),
        )
        penalty = base * conf * status * rep
        contributions.append(
            Contribution(
                rule_id=rule_id,
                title=entry["title"],
                severity=entry["severity"],
                confidence=entry["confidence"],
                status=entry["status"],
                sessions_affected=count,
                base_weight=base,
                confidence_multiplier=conf,
                status_multiplier=status,
                repetition_multiplier=rep,
                penalty=penalty,
            )
        )

    contributions.sort(key=lambda c: (-c.penalty, c.rule_id))
    raw_total = sum(c.penalty for c in contributions)
    cap = float(model["max_total_penalty"])
    capped = raw_total > cap
    total = min(raw_total, cap)
    score = round(max(0.0, float(model["base_score"]) - total), 1)

    return ScoreResult(
        score=score,
        classification=classify(score, model),
        model_version=str(model["model_version"]),
        total_penalty=raw_total,
        capped=capped,
        contributions=contributions,
        severity_counts=severity_counts,
        status_counts=status_counts,
        model=model,
        limitations=limitations or [],
    )

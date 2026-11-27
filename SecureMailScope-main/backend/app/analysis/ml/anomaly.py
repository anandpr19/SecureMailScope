"""Unsupervised anomaly analysis over session feature vectors.

Scope and honesty constraints, enforced in code rather than documentation:

* The detector runs only when the capture holds enough analysable sessions;
  otherwise it returns ``insufficient_data`` and the rule findings stand alone.
* It is trained on the capture being analysed. A result therefore means "unlike
  the rest of this capture", never "matches known attack traffic".
* Nothing here is labelled an attack, an intrusion or malicious. The vocabulary
  is ``anomalous`` / ``typical``, and each result carries the features that
  drove it so an analyst can dismiss it in seconds.
* Fixed seed, fixed estimator count, fixed feature order → identical inputs
  always give identical output.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest

from app.analysis.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, FEATURE_SPECS

STATUS_OK = "completed"
STATUS_INSUFFICIENT = "insufficient_data"
STATUS_DEGENERATE = "no_variance"

_DIRECTIONS = {spec.name: spec.direction for spec in FEATURE_SPECS}


@dataclass(slots=True)
class SessionAnomaly:
    session_id: str
    score: float
    label: str
    contributions: list[dict] = field(default_factory=list)


@dataclass(slots=True)
class AnomalyResult:
    status: str
    detail: str
    model: str = "IsolationForest"
    feature_schema_version: str = FEATURE_SCHEMA_VERSION
    random_seed: int | None = None
    contamination: float | None = None
    n_sessions: int = 0
    n_features: int = 0
    threshold: float | None = None
    anomalous_count: int = 0
    sessions: list[SessionAnomaly] = field(default_factory=list)
    active_features: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "detail": self.detail,
            "model": self.model,
            "feature_schema_version": self.feature_schema_version,
            "random_seed": self.random_seed,
            "contamination": self.contamination,
            "sessions_analyzed": self.n_sessions,
            "features_used": self.n_features,
            "active_features": self.active_features,
            "threshold": self.threshold,
            "anomalous_count": self.anomalous_count,
            "limitations": self.limitations,
        }


_BASE_LIMITATIONS = [
    "The model is trained on this capture alone; results describe deviation "
    "within this sample, not similarity to known attack traffic.",
    "An anomaly is not a confirmed attack and never a finding on its own. "
    "Confirmed issues come from the deterministic rule engine.",
    "A session can be highly insecure and still be 'typical' when the whole "
    "capture is uniformly insecure.",
]


def _explain(
    vector: np.ndarray, median: np.ndarray, scale: np.ndarray, active: list[int], top_n: int = 5
) -> list[dict]:
    """Rank features by robust deviation from the capture's own centre."""
    contributions = []
    for index in active:
        deviation = float(abs(vector[index] - median[index]) / scale[index])
        if deviation < 0.5:
            continue
        name = FEATURE_NAMES[index]
        direction = _DIRECTIONS[name]
        value = float(vector[index])
        centre = float(median[index])
        if direction == "higher_is_safer":
            sense = "weaker than" if value < centre else "stronger than"
        elif direction == "higher_is_riskier":
            sense = "riskier than" if value > centre else "safer than"
        else:
            sense = "below" if value < centre else "above"
        contributions.append(
            {
                "feature": name,
                "value": round(value, 4),
                "capture_median": round(centre, 4),
                "deviation_scaled": round(deviation, 3),
                "direction": direction,
                "explanation": (
                    f"{name} is {round(deviation, 2)}× the capture's typical spread "
                    f"{sense} the median for this capture"
                ),
            }
        )
    contributions.sort(key=lambda item: -item["deviation_scaled"])
    return contributions[:top_n]


def detect_anomalies(
    vectors: dict[str, dict[str, float]],
    *,
    min_sessions: int = 12,
    random_seed: int = 20260101,
    contamination: float = 0.15,
) -> AnomalyResult:
    """Score every session in ``vectors`` (session id → feature mapping)."""
    n = len(vectors)
    if n < min_sessions:
        return AnomalyResult(
            status=STATUS_INSUFFICIENT,
            detail=(
                f"{n} analysable session(s) in this capture; the model requires at least "
                f"{min_sessions} to produce a meaningful distribution. Rule-based findings "
                "and the posture score are unaffected."
            ),
            n_sessions=n,
            random_seed=random_seed,
            contamination=contamination,
            limitations=_BASE_LIMITATIONS,
        )

    session_ids = sorted(vectors)
    matrix = np.array(
        [[vectors[sid].get(name, 0.0) for name in FEATURE_NAMES] for sid in session_ids],
        dtype=np.float64,
    )

    variances = matrix.var(axis=0)
    active = [i for i, v in enumerate(variances) if v > 1e-12]
    if len(active) < 2:
        return AnomalyResult(
            status=STATUS_DEGENERATE,
            detail=(
                "Fewer than two features vary across this capture, so no meaningful "
                "outlier structure exists. Rule-based findings are unaffected."
            ),
            n_sessions=n,
            n_features=len(active),
            random_seed=random_seed,
            contamination=contamination,
            limitations=_BASE_LIMITATIONS,
        )

    reduced = matrix[:, active]
    forest = IsolationForest(
        n_estimators=200,
        max_samples=min(256, n),
        contamination=contamination,
        random_state=random_seed,
        bootstrap=False,
        n_jobs=1,
    )
    forest.fit(reduced)
    raw = forest.score_samples(reduced)
    predictions = forest.predict(reduced)

    lo, hi = float(raw.min()), float(raw.max())
    span = hi - lo
    normalised = (
        np.full_like(raw, 0.0) if span < 1e-12 else (hi - raw) / span
    )

    median = np.median(matrix, axis=0)
    mad = np.median(np.abs(matrix - median), axis=0)
    scale = np.where(mad > 1e-9, mad * 1.4826, np.where(variances > 1e-12, np.sqrt(variances), 1.0))
    scale = np.where(scale > 1e-9, scale, 1.0)

    sessions = []
    for row, session_id in enumerate(session_ids):
        label = "anomalous" if predictions[row] == -1 else "typical"
        sessions.append(
            SessionAnomaly(
                session_id=session_id,
                score=round(float(normalised[row]), 4),
                label=label,
                contributions=_explain(matrix[row], median, scale, active),
            )
        )

    anomalous = [s for s in sessions if s.label == "anomalous"]
    threshold = (
        round(min(s.score for s in anomalous), 4) if anomalous else None
    )

    return AnomalyResult(
        status=STATUS_OK,
        detail=(
            f"Isolation Forest trained on {n} sessions across {len(active)} varying features; "
            f"{len(anomalous)} session(s) fall outside the bulk of this capture."
        ),
        random_seed=random_seed,
        contamination=contamination,
        n_sessions=n,
        n_features=len(active),
        threshold=threshold,
        anomalous_count=len(anomalous),
        sessions=sessions,
        active_features=[FEATURE_NAMES[i] for i in active],
        limitations=_BASE_LIMITATIONS,
    )

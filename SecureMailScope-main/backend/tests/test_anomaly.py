"""Feature extraction and unsupervised anomaly analysis."""

from __future__ import annotations

import pytest

from app.analysis.ml.anomaly import detect_anomalies
from app.analysis.ml.features import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    build_feature_vector,
    schema_documentation,
)


def test_feature_schema_is_documented_and_versioned():
    documentation = schema_documentation()
    assert len(documentation) == len(FEATURE_NAMES)
    assert {d["name"] for d in documentation} == set(FEATURE_NAMES)
    for entry in documentation:
        assert entry["description"]
        assert entry["direction"] in ("higher_is_safer", "higher_is_riskier", "descriptive")
    assert FEATURE_SCHEMA_VERSION == "1.1.0"


def test_vectors_are_complete_and_bounded(analyze):
    result = analyze("mixed_soc_capture")
    for session in result.sessions:
        assert set(session.features) == set(FEATURE_NAMES)
        for name, value in session.features.items():
            assert 0.0 <= value <= 1.0, f"{name}={value} is outside [0,1]"


def test_features_reflect_security_posture(first_session):
    strong = first_session("smtp_starttls_success").features
    weak = first_session("pop3_cleartext_auth").features
    assert strong["encryption_state"] > weak["encryption_state"]
    assert strong["tls_version_rank"] > weak["tls_version_rank"]
    assert strong["cipher_strength"] > weak["cipher_strength"]
    assert weak["cleartext_auth"] == 1.0
    assert strong["cleartext_auth"] == 0.0
    assert strong["forward_secrecy"] == 1.0


def test_features_do_not_depend_on_rule_output(first_session):
    """The detector must be independent of the rule engine, not a restatement."""
    result = first_session("smtp_weak_rc4_1024")
    assert result.findings, "fixture should produce findings"
    assert not any(
        key.startswith("finding") or key.startswith("rule") for key in result.features
    )


def test_insufficient_data_is_reported_not_faked():
    vectors = {f"s{i}": build_feature_vector({}) for i in range(5)}
    result = detect_anomalies(vectors, min_sessions=12)
    assert result.status == "insufficient_data"
    assert "requires at least 12" in result.detail
    assert result.sessions == []
    assert "Rule-based findings and the posture score are unaffected." in result.detail
    assert result.limitations


def test_single_session_capture_reports_insufficient_data(analyze):
    result = analyze("smtp_starttls_success")
    assert result.anomaly.status == "insufficient_data"
    assert result.anomaly.as_dict()["sessions_analyzed"] == 1


def test_degenerate_input_is_reported(analyze):
    identical = {f"s{i}": build_feature_vector({}) for i in range(20)}
    result = detect_anomalies(identical, min_sessions=12)
    assert result.status == "no_variance"
    assert "Rule-based findings are unaffected." in result.detail


def test_detection_runs_and_explains_itself(analyze):
    result = analyze("mixed_soc_capture")
    anomaly = result.anomaly
    assert anomaly.status == "completed"
    assert anomaly.n_sessions >= 12
    assert anomaly.anomalous_count >= 1
    assert anomaly.random_seed == 20260101
    assert anomaly.feature_schema_version == FEATURE_SCHEMA_VERSION

    flagged = [s for s in anomaly.sessions if s.label == "anomalous"]
    assert flagged
    for session in flagged:
        assert 0.0 <= session.score <= 1.0
        assert session.contributions, "an anomaly must say which features drove it"
        for contribution in session.contributions:
            assert contribution["feature"] in FEATURE_NAMES
            assert contribution["explanation"]
            assert contribution["deviation_scaled"] >= 0.5


def test_labels_never_assert_an_attack(analyze):
    result = analyze("mixed_soc_capture")
    assert {s.label for s in result.anomaly.sessions} <= {"anomalous", "typical"}
    text = " ".join(result.anomaly.limitations + [result.anomaly.detail]).lower()
    for forbidden in ("attack detected", "malicious", "intrusion", "compromised host"):
        assert forbidden not in text
    assert "not a confirmed attack" in " ".join(result.anomaly.limitations).lower()


def test_results_are_reproducible(analyze):
    first = analyze("mixed_soc_capture").anomaly
    second = analyze("mixed_soc_capture").anomaly
    assert [(s.session_id, s.score, s.label) for s in first.sessions] == [
        (s.session_id, s.score, s.label) for s in second.sessions
    ]


def test_anomaly_never_influences_the_posture_score(analyze):
    result = analyze("mixed_soc_capture")
    rule_ids_in_score = {c.rule_id for c in result.score.contributions}
    assert rule_ids_in_score <= {f["rule_id"] for f in result.findings}
    assert "anomaly" not in " ".join(rule_ids_in_score).lower()


def test_row_order_does_not_change_results():
    import random

    base = {}
    for i in range(24):
        vector = build_feature_vector({})
        vector["encryption_state"] = (i % 5) / 4
        vector["cipher_strength"] = ((i * 7) % 11) / 10
        vector["packet_count_log"] = ((i * 3) % 9) / 8
        base[f"session-{i:02d}"] = vector

    shuffled_keys = list(base)
    random.Random(7).shuffle(shuffled_keys)
    shuffled = {key: base[key] for key in shuffled_keys}

    first = {s.session_id: (s.score, s.label) for s in detect_anomalies(base).sessions}
    second = {s.session_id: (s.score, s.label) for s in detect_anomalies(shuffled).sessions}
    assert first == second


@pytest.mark.parametrize("field", ["status", "model", "feature_schema_version", "limitations"])
def test_result_serialisation_is_complete(analyze, field):
    assert field in analyze("mixed_soc_capture").anomaly.as_dict()

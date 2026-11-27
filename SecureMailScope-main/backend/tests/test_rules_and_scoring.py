"""Rule loading, evaluation, scoring reproducibility and redaction."""

from __future__ import annotations

import pytest
import yaml

from app.analysis.errors import RuleLoadError
from app.analysis.redaction import redact_line, sanitize_text
from app.analysis.rules.engine import evaluate, get_fact
from app.analysis.rules.loader import load_ruleset
from app.analysis.scoring import classify, compute_score
from tests.conftest import rule_ids


def test_ruleset_loads_with_metadata(ruleset):
    assert len(ruleset.rules) >= 40
    assert ruleset.version == "2026.01.0"
    assert len(ruleset.content_hash) == 64
    assert "RFC 8996" in " ".join(ruleset.standards_baseline)
    assert "NIST SP 800-52 Rev. 2" in " ".join(ruleset.standards_baseline)


def test_every_rule_carries_the_required_metadata(ruleset):
    for rule in ruleset.rules:
        assert rule.id and rule.title and rule.description
        assert rule.severity in ("critical", "high", "medium", "low", "info")
        assert rule.confidence in ("high", "medium", "low")
        assert rule.status in ("confirmed", "suspicious", "informational")
        assert rule.standards, f"{rule.id} has no standards reference"
        assert rule.remediation, f"{rule.id} has no remediation guidance"
        assert rule.version and rule.effective_date


def test_rule_ids_are_unique(ruleset):
    ids = [rule.id for rule in ruleset.rules]
    assert len(ids) == len(set(ids))


def test_content_hash_changes_when_a_pack_changes(tmp_path, ruleset):
    import shutil
    from pathlib import Path

    source = Path(__file__).resolve().parents[2] / "rules"
    shutil.copytree(source, tmp_path / "rules")
    copy = load_ruleset(tmp_path / "rules")
    assert copy.content_hash == ruleset.content_hash

    pack = tmp_path / "rules" / "tls_versions.yaml"
    document = yaml.safe_load(pack.read_text())
    document["rules"][0]["severity"] = "high"
    pack.write_text(yaml.safe_dump(document))
    assert load_ruleset(tmp_path / "rules").content_hash != ruleset.content_hash


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ({"severity": "catastrophic"}, "severity must be one of"),
        ({"confidence": "certain"}, "confidence must be one of"),
        ({"standards": []}, "standards reference is required"),
        ({"match": {"field": "x", "op": "nonsense", "value": 1}}, "not a supported operator"),
        ({"match": {"field": "x", "op": "equals"}}, "requires a 'value'"),
    ],
)
def test_invalid_rules_are_rejected_at_load_time(tmp_path, mutation, message):
    import shutil
    from pathlib import Path

    source = Path(__file__).resolve().parents[2] / "rules"
    shutil.copytree(source, tmp_path / "rules")
    pack = tmp_path / "rules" / "tls_versions.yaml"
    document = yaml.safe_load(pack.read_text())
    document["rules"][0].update(mutation)
    pack.write_text(yaml.safe_dump(document))
    with pytest.raises(RuleLoadError) as exc:
        load_ruleset(tmp_path / "rules")
    assert message in str(exc.value)


def test_duplicate_rule_id_is_rejected(tmp_path):
    import shutil
    from pathlib import Path

    source = Path(__file__).resolve().parents[2] / "rules"
    shutil.copytree(source, tmp_path / "rules")
    pack = tmp_path / "rules" / "tls_versions.yaml"
    document = yaml.safe_load(pack.read_text())
    document["rules"].append(dict(document["rules"][0]))
    pack.write_text(yaml.safe_dump(document))
    with pytest.raises(RuleLoadError, match="duplicate rule id"):
        load_ruleset(tmp_path / "rules")


def test_fact_lookup_handles_missing_paths():
    facts = {"a": {"b": 1}}
    assert get_fact(facts, "a.b") == 1
    assert get_fact(facts, "a.missing").__class__.__name__ == "object"


def test_rules_are_skipped_when_evidence_is_not_observable(ruleset, first_session):
    """TLS 1.3 hides the certificate, so certificate rules must skip, not pass."""
    result = first_session("imaps_tls13")
    evaluation = evaluate(ruleset, result.facts)
    skipped = {skip.rule_id for skip in evaluation.skips}
    assert "CERT-EXPIRED" in skipped
    assert "CERT-WEAK-RSA-KEY" in skipped
    reason = next(s for s in evaluation.skips if s.rule_id == "CERT-EXPIRED")
    assert reason.reason in ("missing_evidence", "evidence_not_observable")
    assert "CERT-NOT-OBSERVABLE-TLS13" in rule_ids(result.findings)


def test_findings_carry_matched_conditions_as_evidence(first_session):
    result = first_session("smtp_weak_rc4_1024")
    rc4 = next(f for f in result.findings if f["rule_id"] == "CIPHER-RC4")
    assert rc4["evidence"]["tls.negotiated_cipher_suite"] == "TLS_RSA_WITH_RC4_128_MD5"
    assert any("cipher_family" in c for c in rc4["evidence"]["_matched_conditions"])
    assert "RFC 7465" in rc4["standards"]
    assert rc4["remediation"]


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("smtp_weak_rc4_1024", {"CIPHER-RC4", "CERT-WEAK-RSA-KEY", "CERT-WEAK-SIGNATURE-HASH"}),
        ("pop3_sslv3_3des", {"TLS-VER-SSL3-NEGOTIATED", "CIPHER-3DES-OR-DES"}),
        ("imap_deprecated_tls10", {"TLS-VER-DEPRECATED-NEGOTIATED", "TLS-VER-BELOW-NIST-MINIMUM"}),
        ("imap_anon_cipher_ipv6", {"CIPHER-ANONYMOUS-KEY-EXCHANGE"}),
        ("smtp_sslv2_hello", {"TLS-VER-SSL2-NEGOTIATED"}),
        ("smtps_expired_certificate", {"CERT-EXPIRED", "CERT-SELF-SIGNED"}),
        ("smtps_not_yet_valid_certificate", {"CERT-NOT-YET-VALID"}),
        ("imaps_hostname_mismatch", {"CERT-HOSTNAME-MISMATCH"}),
        ("pop3_cleartext_auth", {"AUTH-CLEARTEXT-CREDENTIALS", "STARTTLS-NOT-OFFERED"}),
        ("smtp_starttls_offered_unused", {"STARTTLS-OFFERED-NOT-USED"}),
        ("smtp_starttls_rejected", {"STARTTLS-REJECTED", "AUTH-CLEARTEXT-CREDENTIALS"}),
        ("smtp_starttls_stripped", {"STARTTLS-CAPABILITY-STRIPPED"}),
        ("smtp_handshake_failure", {"NEG-FATAL-ALERT"}),
        ("smtp_nonstandard_port", {"NEG-PROTOCOL-PORT-MISMATCH"}),
        ("tcp_edge_cases", {"NEG-STREAM-GAPS"}),
        ("mid_stream_capture", {"NEG-INCOMPLETE-TCP-HANDSHAKE"}),
        ("imaps_tls13", {"CERT-NOT-OBSERVABLE-TLS13"}),
    ],
)
def test_expected_rules_fire_per_scenario(analyze, fixture, expected):
    found = rule_ids(analyze(fixture))
    assert expected <= found, f"missing {expected - found}"


@pytest.mark.parametrize(
    "fixture",
    ["smtp_starttls_success", "imap_starttls_success", "pop3_stls_success",
     "smtps_implicit_tls_strong"],
)
def test_clean_scenarios_produce_no_confirmed_high_findings(analyze, fixture):
    result = analyze(fixture)
    bad = [
        f for f in result.findings
        if f["severity"] in ("critical", "high") and f["status"] == "confirmed"
    ]
    assert bad == [], f"unexpected findings: {[f['rule_id'] for f in bad]}"
    assert result.score.score == 100.0
    assert result.score.classification == "minimal"


def test_findings_are_marked_confirmed_or_suspicious_appropriately(analyze):
    stripped = analyze("smtp_starttls_stripped")
    capability = next(
        f for f in stripped.findings if f["rule_id"] == "STARTTLS-CAPABILITY-STRIPPED"
    )
    assert capability["status"] == "suspicious"
    assert capability["confidence"] == "medium"
    cleartext = next(
        f for f in stripped.findings if f["rule_id"] == "AUTH-CLEARTEXT-CREDENTIALS"
    )
    assert cleartext["status"] == "confirmed"
    assert cleartext["confidence"] == "high"


def test_scoring_is_deterministic_and_explainable(analyze):
    first = analyze("smtp_weak_rc4_1024").score
    second = analyze("smtp_weak_rc4_1024").score
    assert first.score == second.score
    assert [c.rule_id for c in first.contributions] == [c.rule_id for c in second.contributions]
    detail = first.as_dict()
    assert detail["base_score"] == 100
    assert detail["weights"]["severity"]["critical"] == 30.0
    assert sum(c["penalty"] for c in detail["contributions"]) == pytest.approx(
        detail["total_penalty"], abs=1e-6
    )


def test_informational_findings_never_reduce_the_score(scoring_model):
    findings = [
        {"rule_id": "X", "title": "x", "severity": "info", "confidence": "high",
         "status": "informational", "session_id": "s1"},
        {"rule_id": "Y", "title": "y", "severity": "critical", "confidence": "high",
         "status": "informational", "session_id": "s1"},
    ]
    assert compute_score(findings, scoring_model).score == 100.0


def test_suspicious_findings_are_discounted(scoring_model):
    base = {"rule_id": "R", "title": "t", "severity": "high", "confidence": "high",
            "session_id": "s1"}
    confirmed = compute_score([{**base, "status": "confirmed"}], scoring_model)
    suspicious = compute_score([{**base, "status": "suspicious"}], scoring_model)
    assert suspicious.score > confirmed.score
    assert suspicious.total_penalty == pytest.approx(confirmed.total_penalty * 0.6)


def test_repetition_multiplier_is_bounded(scoring_model):
    findings = [
        {"rule_id": "R", "title": "t", "severity": "low", "confidence": "high",
         "status": "confirmed", "session_id": f"s{i}"}
        for i in range(50)
    ]
    result = compute_score(findings, scoring_model)
    assert result.contributions[0].repetition_multiplier == 1.5


def test_score_is_clamped_to_the_band_definitions(scoring_model):
    assert classify(100, scoring_model) == "minimal"
    assert classify(80, scoring_model) == "low"
    assert classify(60, scoring_model) == "moderate"
    assert classify(30, scoring_model) == "high"
    assert classify(0, scoring_model) == "critical"


def test_penalty_cannot_push_the_score_below_zero(analyze):
    result = analyze("mixed_soc_capture")
    assert result.score.score == 0.0
    assert result.score.capped is True
    assert result.score.total_penalty > 100


@pytest.mark.parametrize(
    "line",
    [
        "AUTH PLAIN AGZpeHR1cmUAcGxhY2Vob2xkZXI=",
        "PASS super-secret",
        "USER alice",
        "a01 LOGIN alice super-secret",
        "a01 AUTHENTICATE PLAIN AGZpeA==",
        "APOP alice c4c9334bac560ecc979e58001b3e22fb",
    ],
)
def test_credentials_are_redacted(line):
    redacted, was_redacted = redact_line(line)
    assert was_redacted is True
    assert "[REDACTED]" in redacted
    assert "secret" not in redacted
    assert "alice" not in redacted or line.startswith("APOP") is False


def test_non_credential_lines_are_left_alone():
    for line in ("EHLO client.example.test", "250-STARTTLS", "+OK ready", "* OK IMAP4rev1"):
        redacted, was_redacted = redact_line(line)
        assert was_redacted is False
        assert redacted == line


def test_sanitize_strips_control_characters_and_bounds_length():
    assert "\x00" not in sanitize_text("220 evil\x00\x1b[31mbanner")
    assert "\r" not in sanitize_text("line\r\nbreak")
    assert len(sanitize_text("x" * 5000)) <= 512
    assert sanitize_text(None) is None


def test_markup_in_packet_text_is_kept_as_literal_text():
    value = sanitize_text("220 <script>alert(1)</script> ESMTP")
    assert value == "220 <script>alert(1)</script> ESMTP"

"""Deterministic rule evaluation against a per-session fact dictionary.

The engine is intentionally simple and total: every rule either fires, does
not fire, or is *skipped* with a recorded reason (missing evidence). A skipped
rule is never silently treated as "no problem found" - the skip is reported so
an analyst can see what the capture could not answer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.analysis.rules.loader import Rule, RuleSet

MISSING = object()


@dataclass(slots=True)
class RuleHit:
    rule: Rule
    evidence: dict[str, Any]
    matched_conditions: list[str]

    @property
    def rule_id(self) -> str:
        return self.rule.id


@dataclass(slots=True)
class RuleSkip:
    rule_id: str
    reason: str
    detail: str


@dataclass(slots=True)
class EvaluationResult:
    hits: list[RuleHit] = field(default_factory=list)
    skips: list[RuleSkip] = field(default_factory=list)


def get_fact(facts: dict, path: str) -> Any:
    value: Any = facts
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return MISSING
    return value


def _as_list(value: Any) -> list:
    if value is MISSING or value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _compare(op: str, actual: Any, expected: Any) -> bool:
    if op == "exists":
        return actual is not MISSING and actual is not None
    if op == "not_exists":
        return actual is MISSING or actual is None
    if actual is MISSING:
        return False
    if op == "is_true":
        return bool(actual) is True
    if op == "is_false":
        return bool(actual) is False
    if op == "equals":
        return actual == expected
    if op == "not_equals":
        return actual != expected
    if op == "in":
        return actual in _as_list(expected)
    if op == "not_in":
        return actual not in _as_list(expected)
    if op == "contains":
        return expected in _as_list(actual)
    if op == "not_contains":
        return expected not in _as_list(actual)
    if op == "contains_any":
        values = set(map(str, _as_list(actual)))
        return bool(values & set(map(str, _as_list(expected))))
    if op == "contains_none":
        values = set(map(str, _as_list(actual)))
        return not (values & set(map(str, _as_list(expected))))
    if op == "length_gte":
        return len(_as_list(actual)) >= int(expected)
    if op == "length_lte":
        return len(_as_list(actual)) <= int(expected)
    if op in {"lt", "lte", "gt", "gte"}:
        try:
            left, right = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {
            "lt": left < right,
            "lte": left <= right,
            "gt": left > right,
            "gte": left >= right,
        }[op]
    if op == "matches":
        return bool(re.search(str(expected), str(actual), re.IGNORECASE))
    if op == "any_matches":
        pattern = re.compile(str(expected), re.IGNORECASE)
        return any(pattern.search(str(item)) for item in _as_list(actual))
    return False


def _evaluate(node: dict, facts: dict, matched: list[str]) -> bool:
    if "all" in node:
        return all(_evaluate(child, facts, matched) for child in node["all"])
    if "any" in node:
        results = [_evaluate(child, facts, matched) for child in node["any"]]
        return any(results)
    if "none" in node:
        return not any(_evaluate(child, facts, matched) for child in node["none"])

    field_path = node["field"]
    op = node["op"]
    expected = node.get("value")
    actual = get_fact(facts, field_path)
    outcome = _compare(op, actual, expected)
    if outcome:
        shown = "<missing>" if actual is MISSING else actual
        if isinstance(shown, list) and len(shown) > 8:
            shown = shown[:8] + [f"... (+{len(shown) - 8} more)"]
        matched.append(f"{field_path} {op} {expected!r} → {shown!r}")
    return outcome


def _evidence_available(rule: Rule, facts: dict) -> RuleSkip | None:
    for path in rule.required_fields:
        value = get_fact(facts, path)
        if value is MISSING or value is None or value == []:
            return RuleSkip(
                rule_id=rule.id,
                reason="missing_evidence",
                detail=f"required field '{path}' was not observable in this capture",
            )
    availability = facts.get("availability") or {}
    for path, accepted in rule.required_availability.items():
        marker = availability.get(path, "unavailable")
        if marker not in accepted:
            return RuleSkip(
                rule_id=rule.id,
                reason="evidence_not_observable",
                detail=(
                    f"'{path}' is marked '{marker}' in this capture; the rule requires "
                    f"one of {accepted}"
                ),
            )
    return None


def evaluate(ruleset: RuleSet, facts: dict) -> EvaluationResult:
    """Run every enabled rule against one session's facts."""
    result = EvaluationResult()
    for rule in ruleset.rules:
        if not rule.enabled:
            continue
        skip = _evidence_available(rule, facts)
        if skip is not None:
            result.skips.append(skip)
            continue
        matched: list[str] = []
        if not _evaluate(rule.match, facts, matched):
            continue
        evidence: dict[str, Any] = {}
        for path in rule.evidence_fields:
            value = get_fact(facts, path)
            if value is not MISSING:
                evidence[path] = value
        evidence["_matched_conditions"] = matched
        result.hits.append(RuleHit(rule=rule, evidence=evidence, matched_conditions=matched))
    return result

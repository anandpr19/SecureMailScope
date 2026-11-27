"""Load, validate and hash the YAML rule packs under ``rules/``.

Rules are data, never code. Analysts change policy by editing YAML; the
application is not rebuilt. Every load produces a content hash so a stored
finding can be traced to the exact rule text that produced it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.analysis.errors import RuleLoadError

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
STATUSES = ("confirmed", "suspicious", "informational")

VALID_OPERATORS = {
    "equals", "not_equals", "in", "not_in", "contains", "not_contains",
    "contains_any", "contains_none", "lt", "lte", "gt", "gte",
    "exists", "not_exists", "is_true", "is_false", "matches", "any_matches",
    "length_gte", "length_lte",
}


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    category: str
    match: dict
    evidence_fields: list[str]
    required_fields: list[str]
    required_availability: dict[str, list[str]]
    standards: list[str]
    remediation: str
    version: str
    effective_date: str
    pack: str
    enabled: bool = True
    tags: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "status": self.status,
            "category": self.category,
            "standards": self.standards,
            "remediation": self.remediation,
            "version": self.version,
            "effective_date": self.effective_date,
            "pack": self.pack,
            "tags": self.tags,
            "enabled": self.enabled,
        }


@dataclass(slots=True)
class RuleSet:
    rules: list[Rule]
    version: str
    effective_date: str
    content_hash: str
    sources: list[str]
    standards_baseline: list[str]
    notes: list[str]

    def by_id(self, rule_id: str) -> Rule | None:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def as_dict(self) -> dict:
        return {
            "version": self.version,
            "effective_date": self.effective_date,
            "content_hash": self.content_hash,
            "rule_count": len(self.rules),
            "sources": self.sources,
            "standards_baseline": self.standards_baseline,
            "notes": self.notes,
        }


def _validate_condition(node: Any, rule_id: str, path: str = "match") -> None:
    if not isinstance(node, dict):
        raise RuleLoadError(f"{rule_id}: {path} must be a mapping")
    keys = set(node)
    if keys & {"all", "any", "none"}:
        for key in ("all", "any", "none"):
            if key in node:
                if not isinstance(node[key], list) or not node[key]:
                    raise RuleLoadError(f"{rule_id}: {path}.{key} must be a non-empty list")
                for index, child in enumerate(node[key]):
                    _validate_condition(child, rule_id, f"{path}.{key}[{index}]")
        return
    if "field" not in node or "op" not in node:
        raise RuleLoadError(f"{rule_id}: {path} needs 'field' and 'op' (or all/any/none)")
    if node["op"] not in VALID_OPERATORS:
        raise RuleLoadError(
            f"{rule_id}: {path}.op '{node['op']}' is not a supported operator; "
            f"valid operators are {sorted(VALID_OPERATORS)}"
        )
    if node["op"] not in {"exists", "not_exists", "is_true", "is_false"} and "value" not in node:
        raise RuleLoadError(f"{rule_id}: {path} requires a 'value' for operator '{node['op']}'")


def _build_rule(raw: dict, pack: str, pack_version: str, pack_date: str) -> Rule:
    missing = [
        key
        for key in ("id", "title", "description", "severity", "confidence", "match", "remediation")
        if key not in raw
    ]
    if missing:
        raise RuleLoadError(
            f"rule in pack '{pack}' is missing required key(s): {', '.join(missing)}"
        )
    rule_id = str(raw["id"])
    if raw["severity"] not in SEVERITIES:
        raise RuleLoadError(f"{rule_id}: severity must be one of {SEVERITIES}")
    if raw["confidence"] not in CONFIDENCES:
        raise RuleLoadError(f"{rule_id}: confidence must be one of {CONFIDENCES}")
    status = raw.get("status", "confirmed")
    if status not in STATUSES:
        raise RuleLoadError(f"{rule_id}: status must be one of {STATUSES}")
    _validate_condition(raw["match"], rule_id)

    evidence = raw.get("evidence") or {}
    if not isinstance(evidence, dict):
        raise RuleLoadError(f"{rule_id}: 'evidence' must be a mapping")
    required_availability = evidence.get("required_availability") or {}
    if not isinstance(required_availability, dict):
        raise RuleLoadError(f"{rule_id}: evidence.required_availability must be a mapping")
    for key, value in required_availability.items():
        if not isinstance(value, list) or not value:
            raise RuleLoadError(
                f"{rule_id}: evidence.required_availability['{key}'] must be a non-empty list"
            )

    standards = raw.get("standards") or []
    if not standards:
        raise RuleLoadError(f"{rule_id}: at least one standards reference is required")

    return Rule(
        id=rule_id,
        title=str(raw["title"]),
        description=str(raw["description"]),
        severity=raw["severity"],
        confidence=raw["confidence"],
        status=status,
        category=str(raw.get("category", pack)),
        match=raw["match"],
        evidence_fields=list(evidence.get("fields") or []),
        required_fields=list(evidence.get("required_fields") or []),
        required_availability={k: list(v) for k, v in required_availability.items()},
        standards=[str(s) for s in standards],
        remediation=str(raw["remediation"]),
        version=str(raw.get("version", pack_version)),
        effective_date=str(raw.get("effective_date", pack_date)),
        pack=pack,
        enabled=bool(raw.get("enabled", True)),
        tags=[str(t) for t in (raw.get("tags") or [])],
    )


def load_ruleset(rules_dir: Path) -> RuleSet:
    """Load every ``*.yaml`` rule pack in ``rules_dir`` (index file excluded)."""
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        raise RuleLoadError(f"rules directory not found: {rules_dir}")

    index_path = rules_dir / "ruleset.yaml"
    if not index_path.is_file():
        raise RuleLoadError(f"rule set index not found: {index_path}")
    try:
        index = yaml.safe_load(index_path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise RuleLoadError(f"ruleset.yaml is not valid YAML: {exc}") from exc

    version = str(index.get("version") or "0.0.0")
    effective_date = str(index.get("effective_date") or "unknown")
    standards_baseline = [str(s) for s in (index.get("standards_baseline") or [])]
    notes = [str(s) for s in (index.get("notes") or [])]

    reserved = {"ruleset.yaml", "scoring.yaml"}
    pack_files = sorted(p for p in rules_dir.glob("*.yaml") if p.name not in reserved)
    if not pack_files:
        raise RuleLoadError(f"no rule packs found in {rules_dir}")

    rules: list[Rule] = []
    sources: list[str] = []
    hasher = hashlib.sha256()
    hasher.update(index_path.read_bytes())

    for path in pack_files:
        raw_bytes = path.read_bytes()
        hasher.update(raw_bytes)
        try:
            document = yaml.safe_load(raw_bytes.decode("utf-8")) or {}
        except yaml.YAMLError as exc:
            raise RuleLoadError(f"{path.name} is not valid YAML: {exc}") from exc
        if not isinstance(document, dict):
            raise RuleLoadError(f"{path.name}: top level must be a mapping")
        pack_name = str(document.get("pack") or path.stem)
        pack_version = str(document.get("version") or version)
        pack_date = str(document.get("effective_date") or effective_date)
        entries = document.get("rules")
        if not isinstance(entries, list) or not entries:
            raise RuleLoadError(f"{path.name}: 'rules' must be a non-empty list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise RuleLoadError(f"{path.name}: each rule must be a mapping")
            rules.append(_build_rule(entry, pack_name, pack_version, pack_date))
        sources.append(path.name)

    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleLoadError(f"duplicate rule id: {rule.id}")
        seen.add(rule.id)

    return RuleSet(
        rules=rules,
        version=version,
        effective_date=effective_date,
        content_hash=hasher.hexdigest(),
        sources=sources,
        standards_baseline=standards_baseline,
        notes=notes,
    )

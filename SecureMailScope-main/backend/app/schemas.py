"""Pydantic response and request models - the stable API contract."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
FindingStatus = Literal["confirmed", "suspicious", "informational"]
JobStatus = Literal["queued", "processing", "completed", "failed"]
ReportFormat = Literal["json", "html", "pdf"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def _stamp_utc(self):
        """Attach UTC to naive datetimes.

        Every timestamp is stored in UTC, but SQLite has no timezone type and
        returns naive values. Emitting those over the API would let a client
        read them as local time, so the offset is restored here - otherwise a
        capture window can appear hours away from when it was recorded.
        """
        for name, value in self.__dict__.items():
            if isinstance(value, datetime) and value.tzinfo is None:
                object.__setattr__(self, name, value.replace(tzinfo=UTC))
        return self


class ErrorDetail(BaseModel):
    code: str = Field(description="Stable machine-readable error code")
    message: str
    detail: str | None = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


class ReadinessCheck(BaseModel):
    name: str
    ok: bool
    detail: str | None = None


class ReadinessResponse(BaseModel):
    status: Literal["ready", "degraded"]
    checks: list[ReadinessCheck]
    tool_version: str
    ruleset_version: str | None = None
    ruleset_hash: str | None = None
    feature_schema_version: str
    scoring_model_version: str
    capabilities: dict[str, bool]


class AnalysisJobResponse(ORMModel):
    id: str
    capture_id: str
    status: JobStatus
    stage: str | None = None
    progress: float
    backend: str
    error_code: str | None = None
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class CaptureSummary(ORMModel):
    id: str
    original_filename: str
    sha256: str
    size_bytes: int
    file_format: str | None = None
    link_type: str | None = None
    packet_count: int
    truncated: bool
    case_reference: str | None = None
    posture_score: float | None = None
    risk_classification: str | None = None
    anomaly_status: str | None = None
    created_at: datetime
    expires_at: datetime | None = None
    capture_started_at: datetime | None = None
    capture_ended_at: datetime | None = None
    session_count: int = 0
    finding_count: int = 0
    latest_job: AnalysisJobResponse | None = None


class CaptureListResponse(BaseModel):
    items: list[CaptureSummary]
    total: int
    limit: int
    offset: int


class UploadResponse(BaseModel):
    capture: CaptureSummary
    job: AnalysisJobResponse
    duplicate_of: str | None = Field(
        default=None,
        description="Existing capture id when this file was already uploaded",
    )


class TLSHandshakeResponse(ORMModel):
    client_hello_seen: bool
    server_hello_seen: bool
    handshake_complete: bool
    record_version: str | None = None
    client_max_version: str | None = None
    offered_versions: list[str] | None = None
    negotiated_version: str | None = None
    version_source: str | None = None
    offered_cipher_suites: list[dict] | None = None
    negotiated_cipher_suite: str | None = None
    negotiated_cipher_id: int | None = None
    key_exchange: str | None = None
    authentication: str | None = None
    encryption_algorithm: str | None = None
    mac_algorithm: str | None = None
    forward_secrecy: str | None = None
    supported_groups: list[str] | None = None
    negotiated_group: str | None = None
    signature_algorithms: list[str] | None = None
    alpn_offered: list[str] | None = None
    alpn_selected: str | None = None
    sni: str | None = None
    session_reuse: str | None = None
    renegotiation_info: bool | None = None
    compression_methods: list[str] | None = None
    certificate_visibility: str
    alerts: list[dict] | None = None
    field_availability: dict[str, str] | None = None


class CertificateResponse(ORMModel):
    id: str
    chain_position: int
    subject: str | None = None
    subject_common_name: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    sha256_fingerprint: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_expired: bool | None = None
    is_not_yet_valid: bool | None = None
    days_until_expiry: int | None = None
    validity_days: int | None = None
    public_key_algorithm: str | None = None
    public_key_size: int | None = None
    public_key_curve: str | None = None
    signature_algorithm: str | None = None
    signature_hash: str | None = None
    san_dns: list[str] | None = None
    san_ip: list[str] | None = None
    basic_constraints_ca: bool | None = None
    key_usage: list[str] | None = None
    extended_key_usage: list[str] | None = None
    self_signed: bool | None = None
    chain_status: str
    chain_notes: list[str] | None = None
    hostname_match: str
    expected_hostname: str | None = None
    parse_status: str


class SessionSummary(ORMModel):
    id: str
    stream_index: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    ip_version: int
    protocol: str
    protocol_confidence: float
    protocol_evidence: str | None = None
    encryption_state: str
    starttls_state: str | None = None
    cleartext_auth_observed: bool
    packet_count: int
    bytes_client_to_server: int
    bytes_server_to_client: int
    retransmission_count: int
    out_of_order_count: int
    gap_count: int
    termination: str | None = None
    complete_handshake: bool
    started_at: datetime | None = None
    duration_seconds: float | None = None
    negotiated_version: str | None = None
    negotiated_cipher_suite: str | None = None
    certificate_visibility: str | None = None
    finding_count: int = 0
    max_severity: str | None = None
    anomaly_label: str | None = None
    anomaly_score: float | None = None


class SessionListResponse(BaseModel):
    items: list[SessionSummary]
    total: int
    limit: int
    offset: int


class AnalysisFeatureResponse(ORMModel):
    schema_version: str
    features: dict[str, float]
    anomaly_score: float | None = None
    anomaly_label: str | None = None
    contributions: list[dict] | None = None


class FindingResponse(ORMModel):
    id: str
    capture_id: str
    session_id: str | None = None
    rule_id: str
    rule_version: str | None = None
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    category: str | None = None
    evidence: dict[str, Any] | None = None
    standards: list[str] | None = None
    remediation: str | None = None
    packet_range: list[int | None] | None = None


class FindingListResponse(BaseModel):
    items: list[FindingResponse]
    total: int
    limit: int
    offset: int


class SessionDetailResponse(BaseModel):
    session: SessionSummary
    handshake: TLSHandshakeResponse | None = None
    certificates: list[CertificateResponse] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)
    timeline: list[dict] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    server_banner: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    auth_mechanisms: list[str] = Field(default_factory=list)
    feature: AnalysisFeatureResponse | None = None


class CountEntry(BaseModel):
    key: str
    count: int


class MetricsResponse(BaseModel):
    capture: CaptureSummary
    posture_score: float | None
    risk_classification: str | None
    scoring: dict[str, Any] | None
    anomaly: dict[str, Any] | None
    severity_distribution: list[CountEntry]
    status_distribution: list[CountEntry]
    protocol_distribution: list[CountEntry]
    encryption_distribution: list[CountEntry]
    tls_version_distribution: list[CountEntry]
    cipher_distribution: list[CountEntry]
    certificate_status_distribution: list[CountEntry]
    top_findings: list[FindingResponse]
    limitations: list[str]
    ruleset_version: str | None = None
    feature_schema_version: str | None = None
    tool_version: str | None = None


class ReportArtifactResponse(ORMModel):
    id: str
    capture_id: str
    format: ReportFormat
    filename: str
    size_bytes: int
    sha256: str | None = None
    generated_at: datetime


class RuleSummary(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    category: str
    standards: list[str]
    remediation: str
    version: str
    effective_date: str
    pack: str
    tags: list[str]
    enabled: bool


class RuleSetResponse(BaseModel):
    version: str
    effective_date: str
    content_hash: str
    rule_count: int
    sources: list[str]
    standards_baseline: list[str]
    notes: list[str]
    rules: list[RuleSummary]


class FeatureSchemaResponse(BaseModel):
    version: str
    features: list[dict[str, str]]
    model: str
    random_seed: int
    min_sessions: int
    contamination: float

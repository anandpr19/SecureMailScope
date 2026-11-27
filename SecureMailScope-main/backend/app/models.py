"""SQLAlchemy ORM models.

Design notes
------------
* Portable column types only (no JSONB / ARRAY / native UUID) so a single
  Alembic revision serves both PostgreSQL and SQLite.
* Every analytic row keeps provenance back to its capture, flow and packet
  range so a finding can always be traced to observed bytes.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_id() -> str:
    return uuid.uuid4().hex


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class RuleSetVersion(Base):
    """A loaded, hashed snapshot of the YAML rule packs under ``rules/``."""

    __tablename__ = "rule_set_version"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    effective_date: Mapped[str] = mapped_column(String(32), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    rule_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sources: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    captures: Mapped[list[Capture]] = relationship(back_populates="rule_set")


class Capture(Base):
    __tablename__ = "capture"
    __table_args__ = (
        Index("ix_capture_sha256", "sha256"),
        Index("ix_capture_created_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    link_type: Mapped[str | None] = mapped_column(String(64))
    file_format: Mapped[str | None] = mapped_column(String(32))
    packet_count: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    capture_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    capture_ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    case_reference: Mapped[str | None] = mapped_column(String(128))
    notes: Mapped[str | None] = mapped_column(Text)

    posture_score: Mapped[float | None] = mapped_column(Float)
    risk_classification: Mapped[str | None] = mapped_column(String(32))
    scoring_detail: Mapped[dict | None] = mapped_column(JSON)
    anomaly_status: Mapped[str | None] = mapped_column(String(32))
    anomaly_detail: Mapped[dict | None] = mapped_column(JSON)
    analysis_limitations: Mapped[list | None] = mapped_column(JSON)

    rule_set_id: Mapped[str | None] = mapped_column(ForeignKey("rule_set_version.id"))
    feature_schema_version: Mapped[str | None] = mapped_column(String(32))
    tool_version: Mapped[str | None] = mapped_column(String(32))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    rule_set: Mapped[RuleSetVersion | None] = relationship(back_populates="captures")
    jobs: Mapped[list[AnalysisJob]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )
    sessions: Mapped[list[NetworkSession]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )
    reports: Mapped[list[ReportArtifact]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )


class AnalysisJob(Base):
    __tablename__ = "analysis_job"
    __table_args__ = (Index("ix_job_status", "status"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    capture_id: Mapped[str] = mapped_column(
        ForeignKey("capture.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    stage: Mapped[str | None] = mapped_column(String(64))
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    backend: Mapped[str] = mapped_column(String(16), default="inline")
    external_job_id: Mapped[str | None] = mapped_column(String(128))
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    capture: Mapped[Capture] = relationship(back_populates="jobs")


class NetworkSession(Base):
    """One reconstructed bidirectional TCP flow."""

    __tablename__ = "network_session"
    __table_args__ = (
        UniqueConstraint("capture_id", "flow_key", name="uq_session_capture_flow"),
        Index("ix_session_protocol", "capture_id", "protocol"),
        Index("ix_session_encryption", "capture_id", "encryption_state"),
        Index("ix_session_server", "capture_id", "server_ip", "server_port"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    capture_id: Mapped[str] = mapped_column(
        ForeignKey("capture.id", ondelete="CASCADE"), nullable=False
    )
    flow_key: Mapped[str] = mapped_column(String(160), nullable=False)
    stream_index: Mapped[int] = mapped_column(Integer, nullable=False)

    client_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    client_port: Mapped[int] = mapped_column(Integer, nullable=False)
    server_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    server_port: Mapped[int] = mapped_column(Integer, nullable=False)
    ip_version: Mapped[int] = mapped_column(Integer, default=4)

    protocol: Mapped[str] = mapped_column(String(16), default="unknown")
    protocol_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    protocol_evidence: Mapped[str | None] = mapped_column(String(32))

    encryption_state: Mapped[str] = mapped_column(String(32), default="unknown")
    starttls_state: Mapped[str | None] = mapped_column(String(32))
    starttls_offered: Mapped[bool] = mapped_column(Boolean, default=False)
    starttls_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    starttls_accepted: Mapped[bool] = mapped_column(Boolean, default=False)
    cleartext_auth_observed: Mapped[bool] = mapped_column(Boolean, default=False)
    auth_mechanisms: Mapped[list | None] = mapped_column(JSON)
    server_banner: Mapped[str | None] = mapped_column(Text)
    ehlo_capabilities: Mapped[list | None] = mapped_column(JSON)

    packet_count: Mapped[int] = mapped_column(Integer, default=0)
    first_packet_index: Mapped[int | None] = mapped_column(Integer)
    last_packet_index: Mapped[int | None] = mapped_column(Integer)
    bytes_client_to_server: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_server_to_client: Mapped[int] = mapped_column(BigInteger, default=0)
    retransmission_count: Mapped[int] = mapped_column(Integer, default=0)
    out_of_order_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_segment_count: Mapped[int] = mapped_column(Integer, default=0)
    gap_count: Mapped[int] = mapped_column(Integer, default=0)
    missing_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    termination: Mapped[str | None] = mapped_column(String(16))
    complete_handshake: Mapped[bool] = mapped_column(Boolean, default=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_seconds: Mapped[float | None] = mapped_column(Float)

    protocol_timeline: Mapped[list | None] = mapped_column(JSON)
    notes: Mapped[list | None] = mapped_column(JSON)

    capture: Mapped[Capture] = relationship(back_populates="sessions")
    handshake: Mapped[TLSHandshake | None] = relationship(
        back_populates="session", cascade="all, delete-orphan", uselist=False
    )
    findings: Mapped[list[Finding]] = relationship(back_populates="session")
    feature: Mapped[AnalysisFeature | None] = relationship(
        back_populates="session", cascade="all, delete-orphan", uselist=False
    )


class TLSHandshake(Base):
    __tablename__ = "tls_handshake"
    __table_args__ = (Index("ix_handshake_version", "negotiated_version"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    session_id: Mapped[str] = mapped_column(
        ForeignKey("network_session.id", ondelete="CASCADE"), nullable=False, unique=True
    )

    client_hello_seen: Mapped[bool] = mapped_column(Boolean, default=False)
    server_hello_seen: Mapped[bool] = mapped_column(Boolean, default=False)
    handshake_complete: Mapped[bool] = mapped_column(Boolean, default=False)

    record_version: Mapped[str | None] = mapped_column(String(16))
    client_max_version: Mapped[str | None] = mapped_column(String(16))
    offered_versions: Mapped[list | None] = mapped_column(JSON)
    negotiated_version: Mapped[str | None] = mapped_column(String(16))
    version_source: Mapped[str | None] = mapped_column(String(32))

    offered_cipher_suites: Mapped[list | None] = mapped_column(JSON)
    negotiated_cipher_suite: Mapped[str | None] = mapped_column(String(64))
    negotiated_cipher_id: Mapped[int | None] = mapped_column(Integer)
    key_exchange: Mapped[str | None] = mapped_column(String(32))
    authentication: Mapped[str | None] = mapped_column(String(32))
    encryption_algorithm: Mapped[str | None] = mapped_column(String(32))
    mac_algorithm: Mapped[str | None] = mapped_column(String(32))
    forward_secrecy: Mapped[str | None] = mapped_column(String(24))

    supported_groups: Mapped[list | None] = mapped_column(JSON)
    negotiated_group: Mapped[str | None] = mapped_column(String(32))
    signature_algorithms: Mapped[list | None] = mapped_column(JSON)
    peer_signature_algorithm: Mapped[str | None] = mapped_column(String(48))
    alpn_offered: Mapped[list | None] = mapped_column(JSON)
    alpn_selected: Mapped[str | None] = mapped_column(String(32))
    sni: Mapped[str | None] = mapped_column(String(255))
    session_reuse: Mapped[str | None] = mapped_column(String(24))
    renegotiation_info: Mapped[bool | None] = mapped_column(Boolean)
    compression_methods: Mapped[list | None] = mapped_column(JSON)

    certificate_visibility: Mapped[str] = mapped_column(String(24), default="unavailable")
    alerts: Mapped[list | None] = mapped_column(JSON)
    field_availability: Mapped[dict | None] = mapped_column(JSON)
    first_packet_index: Mapped[int | None] = mapped_column(Integer)
    last_packet_index: Mapped[int | None] = mapped_column(Integer)

    session: Mapped[NetworkSession] = relationship(back_populates="handshake")
    certificates: Mapped[list[Certificate]] = relationship(
        back_populates="handshake", cascade="all, delete-orphan"
    )


class Certificate(Base):
    __tablename__ = "certificate"
    __table_args__ = (
        Index("ix_certificate_fingerprint", "sha256_fingerprint"),
        Index("ix_certificate_handshake", "handshake_id", "chain_position"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    handshake_id: Mapped[str] = mapped_column(
        ForeignKey("tls_handshake.id", ondelete="CASCADE"), nullable=False
    )
    chain_position: Mapped[int] = mapped_column(Integer, default=0)

    subject: Mapped[str | None] = mapped_column(Text)
    subject_common_name: Mapped[str | None] = mapped_column(String(255))
    issuer: Mapped[str | None] = mapped_column(Text)
    issuer_common_name: Mapped[str | None] = mapped_column(String(255))
    serial_number: Mapped[str | None] = mapped_column(String(80))
    sha256_fingerprint: Mapped[str | None] = mapped_column(String(64))

    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_expired: Mapped[bool | None] = mapped_column(Boolean)
    is_not_yet_valid: Mapped[bool | None] = mapped_column(Boolean)
    days_until_expiry: Mapped[int | None] = mapped_column(Integer)
    validity_days: Mapped[int | None] = mapped_column(Integer)

    public_key_algorithm: Mapped[str | None] = mapped_column(String(32))
    public_key_size: Mapped[int | None] = mapped_column(Integer)
    public_key_curve: Mapped[str | None] = mapped_column(String(32))
    signature_algorithm: Mapped[str | None] = mapped_column(String(64))
    signature_hash: Mapped[str | None] = mapped_column(String(32))
    version: Mapped[str | None] = mapped_column(String(16))

    san_dns: Mapped[list | None] = mapped_column(JSON)
    san_ip: Mapped[list | None] = mapped_column(JSON)
    basic_constraints_ca: Mapped[bool | None] = mapped_column(Boolean)
    path_length: Mapped[int | None] = mapped_column(Integer)
    key_usage: Mapped[list | None] = mapped_column(JSON)
    extended_key_usage: Mapped[list | None] = mapped_column(JSON)

    self_signed: Mapped[bool | None] = mapped_column(Boolean)
    chain_status: Mapped[str] = mapped_column(String(32), default="incomplete")
    chain_notes: Mapped[list | None] = mapped_column(JSON)
    hostname_match: Mapped[str] = mapped_column(String(24), default="unavailable")
    expected_hostname: Mapped[str | None] = mapped_column(String(255))
    parse_status: Mapped[str] = mapped_column(String(24), default="parsed")
    parse_error: Mapped[str | None] = mapped_column(Text)

    handshake: Mapped[TLSHandshake] = relationship(back_populates="certificates")


class Finding(Base):
    __tablename__ = "finding"
    __table_args__ = (
        Index("ix_finding_capture_severity", "capture_id", "severity"),
        Index("ix_finding_rule", "capture_id", "rule_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    capture_id: Mapped[str] = mapped_column(
        ForeignKey("capture.id", ondelete="CASCADE"), nullable=False
    )
    session_id: Mapped[str | None] = mapped_column(
        ForeignKey("network_session.id", ondelete="CASCADE")
    )

    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str | None] = mapped_column(String(32))
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    severity_weight: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="confirmed")
    category: Mapped[str | None] = mapped_column(String(48))
    evidence: Mapped[dict | None] = mapped_column(JSON)
    standards: Mapped[list | None] = mapped_column(JSON)
    remediation: Mapped[str | None] = mapped_column(Text)
    packet_range: Mapped[list | None] = mapped_column(JSON)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    capture: Mapped[Capture] = relationship(back_populates="findings")
    session: Mapped[NetworkSession | None] = relationship(back_populates="findings")


class AnalysisFeature(Base):
    """Per-session feature vector fed to the anomaly detector."""

    __tablename__ = "analysis_feature"
    __table_args__ = (Index("ix_feature_capture", "capture_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    capture_id: Mapped[str] = mapped_column(
        ForeignKey("capture.id", ondelete="CASCADE"), nullable=False
    )
    session_id: Mapped[str] = mapped_column(
        ForeignKey("network_session.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    features: Mapped[dict] = mapped_column(JSON, nullable=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float)
    anomaly_label: Mapped[str | None] = mapped_column(String(32))
    contributions: Mapped[list | None] = mapped_column(JSON)

    session: Mapped[NetworkSession] = relationship(back_populates="feature")


class ReportArtifact(Base):
    __tablename__ = "report_artifact"
    __table_args__ = (
        UniqueConstraint("capture_id", "format", name="uq_report_capture_format"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    capture_id: Mapped[str] = mapped_column(
        ForeignKey("capture.id", ondelete="CASCADE"), nullable=False
    )
    format: Mapped[str] = mapped_column(String(8), nullable=False)
    filename: Mapped[str] = mapped_column(String(160), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    sha256: Mapped[str | None] = mapped_column(String(64))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    capture: Mapped[Capture] = relationship(back_populates="reports")

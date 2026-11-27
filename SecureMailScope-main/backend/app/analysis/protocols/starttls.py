"""Shared STARTTLS/STLS machinery.

Vocabulary used across the three protocol state machines:

``starttls_state``
    ``not_applicable``            implicit TLS on a dedicated port
    ``not_offered``               server never advertised an upgrade
    ``offered_not_used``          advertised, client never asked
    ``requested_rejected``        client asked, server refused
    ``upgraded``                  valid request + valid success response + TLS bytes
    ``upgrade_claimed_no_tls``    success response but no TLS records followed
    ``tls_without_negotiation``   TLS records with no valid upgrade transition
    ``truncated``                 negotiation cut short by the capture
    ``ambiguous``                 conflicting/undecidable evidence

``encryption_state``
    ``cleartext`` | ``implicit_tls`` | ``starttls_upgraded`` |
    ``starttls_failed_cleartext`` | ``tls_without_negotiation`` | ``unknown``
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.analysis.tcp_reassembly import DirectionStream
from app.analysis.tls.records import looks_like_sslv2_client_hello, looks_like_tls

STRIPPED_TOKEN = re.compile(r"^X{4,}$")


@dataclass(slots=True)
class TimelineEntry:
    order: int
    timestamp: float
    packet_index: int
    direction: str
    event: str
    detail: str
    encryption: str

    def as_dict(self) -> dict:
        return {
            "order": self.order,
            "timestamp": self.timestamp,
            "packet_index": self.packet_index,
            "direction": self.direction,
            "event": self.event,
            "detail": self.detail,
            "encryption": self.encryption,
        }


@dataclass(slots=True)
class ProtocolAnalysis:
    protocol: str = "unknown"
    confidence: float = 0.0
    evidence: str = "none"
    encryption_state: str = "unknown"
    starttls_state: str = "ambiguous"
    starttls_offered: bool = False
    starttls_requested: bool = False
    starttls_accepted: bool = False
    cleartext_auth_observed: bool = False
    cleartext_transaction_observed: bool = False
    auth_mechanisms: list[str] = field(default_factory=list)
    server_banner: str | None = None
    capabilities: list[str] = field(default_factory=list)
    timeline: list[TimelineEntry] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    indicators: dict = field(default_factory=dict)
    tls_start_c2s: int | None = None
    tls_start_s2c: int | None = None
    tls_start_source: str = "none"
    expected_tls_start_c2s: int | None = None
    expected_tls_start_s2c: int | None = None

    def add(
        self,
        *,
        timestamp: float,
        packet_index: int,
        direction: str,
        event: str,
        detail: str,
        encryption: str,
    ) -> None:
        self.timeline.append(
            TimelineEntry(
                order=len(self.timeline),
                timestamp=timestamp,
                packet_index=packet_index,
                direction=direction,
                event=event,
                detail=detail,
                encryption=encryption,
            )
        )

    def note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)


def find_tls_start(stream: DirectionStream) -> tuple[int | None, str]:
    """Locate the first plausible TLS/SSL record boundary in a direction.

    Only start-of-run and post-newline positions are considered, so arbitrary
    binary payload cannot be mistaken for a handshake mid-line.
    """
    for run in stream.runs:
        data = run.data
        candidates = [0]
        position = data.find(b"\n")
        while position != -1 and len(candidates) < 512:
            candidates.append(position + 1)
            position = data.find(b"\n", position + 1)
        for candidate in candidates:
            window = data[candidate : candidate + 16]
            if looks_like_tls(window):
                return run.offset + candidate, "tls_record_header"
            if looks_like_sslv2_client_hello(data[candidate : candidate + 64]):
                return run.offset + candidate, "sslv2_client_hello"
    return None, "none"


def bytes_from(stream: DirectionStream, start_offset: int | None) -> bytes:
    """Contiguous bytes of ``stream`` beginning at ``start_offset``."""
    if start_offset is None:
        return b""
    for run in stream.runs:
        if run.offset <= start_offset < run.end:
            return run.data[start_offset - run.offset :]
    return b""


def detect_stripping(tokens: list[str]) -> list[str]:
    """Return capability tokens that look deliberately blanked."""
    return [token for token in tokens if STRIPPED_TOKEN.match(token.strip())]


def resolve_encryption_state(analysis: ProtocolAnalysis, *, implicit: bool) -> None:
    """Derive ``encryption_state`` and ``starttls_state`` from collected evidence."""
    tls_seen = analysis.tls_start_c2s is not None or analysis.tls_start_s2c is not None

    if implicit:
        analysis.starttls_state = "not_applicable"
        analysis.encryption_state = "implicit_tls" if tls_seen else "unknown"
        if not tls_seen:
            analysis.starttls_state = "ambiguous"
            analysis.note(
                "connection is on an implicit-TLS port but no TLS record header was observed"
            )
        return

    if analysis.starttls_requested and analysis.starttls_accepted:
        if tls_seen:
            analysis.starttls_state = "upgraded"
            analysis.encryption_state = "starttls_upgraded"
            expected = analysis.expected_tls_start_s2c
            observed = analysis.tls_start_s2c
            if expected is not None and observed is not None and observed < expected:
                analysis.indicators["tls_before_upgrade_point"] = {
                    "expected_offset": expected,
                    "observed_offset": observed,
                }
                analysis.note(
                    "TLS records begin before the negotiated upgrade point in the server "
                    "stream; the transition evidence is inconsistent"
                )
        else:
            analysis.starttls_state = "upgrade_claimed_no_tls"
            analysis.encryption_state = "unknown"
            analysis.note(
                "server accepted the upgrade but no TLS records follow in the capture "
                "(truncated capture or failed handshake)"
            )
        return

    if analysis.starttls_requested and not analysis.starttls_accepted:
        analysis.starttls_state = "requested_rejected"
        analysis.encryption_state = (
            "tls_without_negotiation" if tls_seen else "starttls_failed_cleartext"
        )
        if tls_seen:
            analysis.note(
                "TLS records appear although the upgrade request was refused; "
                "transition evidence is inconsistent"
            )
        return

    if tls_seen:
        analysis.starttls_state = "tls_without_negotiation"
        analysis.encryption_state = "tls_without_negotiation"
        analysis.note(
            "TLS record header observed without a preceding successful upgrade command"
        )
        return

    if analysis.starttls_offered:
        analysis.starttls_state = "offered_not_used"
    else:
        analysis.starttls_state = "not_offered"
    analysis.encryption_state = "cleartext"

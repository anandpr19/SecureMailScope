"""TLS handshake reconstruction from passively observed bytes.

Honesty rules baked in here:

* Nothing is inferred that was not on the wire. Every reported field carries an
  availability marker: ``observable``, ``unavailable``, ``inconclusive`` or
  ``requires_keylog``.
* Once TLS 1.3 is negotiated, the Certificate message is inside the encrypted
  handshake. It is reported as ``requires_keylog`` - never fabricated, never
  guessed from the ClientHello.
* A handshake that stops mid-flight is ``inconclusive``, not "failed".
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from app.analysis.tls.constants import (
    ALERT_DESCRIPTIONS,
    ALERT_LEVELS,
    EXTENSION_NAMES,
    GREASE_VALUES,
    HANDSHAKE_TYPES,
    NAMED_GROUPS,
    RECORD_ALERT,
    RECORD_APPLICATION_DATA,
    RECORD_CHANGE_CIPHER_SPEC,
    RECORD_HANDSHAKE,
    SIGNATURE_SCHEMES,
    CipherSuiteInfo,
    cipher_suite_info,
    version_name,
    version_rank,
)
from app.analysis.tls.records import RecordScan, parse_records

OBSERVABLE = "observable"
UNAVAILABLE = "unavailable"
INCONCLUSIVE = "inconclusive"
REQUIRES_KEYLOG = "requires_keylog"


@dataclass(slots=True)
class TLSAlert:
    level: str
    description: str
    code: int
    direction: str


@dataclass(slots=True)
class HandshakeAnalysis:
    client_hello_seen: bool = False
    server_hello_seen: bool = False
    handshake_complete: bool = False

    record_version: str | None = None
    client_max_version: str | None = None
    offered_versions: list[str] = field(default_factory=list)
    negotiated_version: str | None = None
    version_source: str | None = None

    offered_cipher_suites: list[dict] = field(default_factory=list)
    negotiated_cipher_suite: str | None = None
    negotiated_cipher_id: int | None = None
    negotiated_cipher_info: CipherSuiteInfo | None = None
    key_exchange: str | None = None
    authentication: str | None = None
    encryption_algorithm: str | None = None
    mac_algorithm: str | None = None
    forward_secrecy: str = UNAVAILABLE

    supported_groups: list[str] = field(default_factory=list)
    negotiated_group: str | None = None
    signature_algorithms: list[str] = field(default_factory=list)
    peer_signature_algorithm: str | None = None
    alpn_offered: list[str] = field(default_factory=list)
    alpn_selected: str | None = None
    sni: str | None = None
    session_reuse: str = UNAVAILABLE
    renegotiation_info: bool | None = None
    compression_methods: list[str] = field(default_factory=list)

    certificate_visibility: str = UNAVAILABLE
    certificate_der: list[bytes] = field(default_factory=list)
    alerts: list[TLSAlert] = field(default_factory=list)
    sslv2_client_hello: bool = False

    field_availability: dict[str, str] = field(default_factory=dict)
    parse_notes: list[str] = field(default_factory=list)
    client_scan_status: str = "not_tls"
    server_scan_status: str = "not_tls"

    def note(self, message: str) -> None:
        if message not in self.parse_notes:
            self.parse_notes.append(message)


_COMPRESSION_NAMES = {0: "null", 1: "DEFLATE", 64: "LZS"}


def _u16(buf: bytes, pos: int) -> int:
    return struct.unpack("!H", buf[pos : pos + 2])[0]


def _u24(buf: bytes, pos: int) -> int:
    return (buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2]


def _reassemble_handshake(records) -> tuple[list[tuple[int, bytes]], bool]:
    """Concatenate plaintext handshake payloads and split them into messages.

    Collection stops at ChangeCipherSpec: every handshake record after it in
    that direction is encrypted (the Finished message, and on TLS 1.3 the whole
    server flight). Feeding those ciphertext bytes to a plaintext parser would
    report a truncated handshake on every healthy session.

    Returns ``(messages, truncated)`` where each message is ``(type, body)``.
    """
    plaintext: list[bytes] = []
    for record in records:
        if record.content_type == RECORD_CHANGE_CIPHER_SPEC:
            break
        if record.content_type == RECORD_HANDSHAKE:
            plaintext.append(record.payload)
    buffer = b"".join(plaintext)
    messages: list[tuple[int, bytes]] = []
    pos = 0
    truncated = False
    while pos + 4 <= len(buffer):
        msg_type = buffer[pos]
        length = _u24(buffer, pos + 1)
        body_start = pos + 4
        body_end = body_start + length
        if body_end > len(buffer):
            truncated = True
            break
        messages.append((msg_type, buffer[body_start:body_end]))
        pos = body_end
    if pos < len(buffer) and not truncated:
        truncated = True
    return messages, truncated


def _parse_extensions(buf: bytes, pos: int) -> list[tuple[int, bytes]]:
    extensions: list[tuple[int, bytes]] = []
    if pos + 2 > len(buf):
        return extensions
    total = _u16(buf, pos)
    pos += 2
    end = min(pos + total, len(buf))
    while pos + 4 <= end:
        ext_type = _u16(buf, pos)
        ext_len = _u16(buf, pos + 2)
        body_start = pos + 4
        body_end = body_start + ext_len
        if body_end > end:
            break
        extensions.append((ext_type, buf[body_start:body_end]))
        pos = body_end
    return extensions


def _parse_client_hello(body: bytes, analysis: HandshakeAnalysis) -> None:
    if len(body) < 38:
        analysis.note("ClientHello truncated before session id")
        return
    analysis.client_hello_seen = True
    legacy_version = _u16(body, 0)
    analysis.client_max_version = version_name(legacy_version)
    pos = 2 + 32
    session_id_len = body[pos]
    pos += 1
    pos += session_id_len
    if pos + 2 > len(body):
        analysis.note("ClientHello truncated before cipher suites")
        return
    cs_len = _u16(body, pos)
    pos += 2
    suites: list[dict] = []
    for offset in range(pos, min(pos + cs_len, len(body)) - 1, 2):
        cipher_id = _u16(body, offset)
        if cipher_id in GREASE_VALUES:
            continue
        suites.append(cipher_suite_info(cipher_id).as_dict())
    analysis.offered_cipher_suites = suites
    pos += cs_len
    if pos < len(body):
        comp_len = body[pos]
        pos += 1
        analysis.compression_methods = [
            _COMPRESSION_NAMES.get(b, f"unknown-{b}") for b in body[pos : pos + comp_len]
        ]
        pos += comp_len

    offered = {analysis.client_max_version} if analysis.client_max_version else set()
    for ext_type, ext_body in _parse_extensions(body, pos):
        name = EXTENSION_NAMES.get(ext_type)
        if name == "server_name" and len(ext_body) >= 5:
            list_len = _u16(ext_body, 0)
            inner = ext_body[2 : 2 + list_len]
            if len(inner) >= 3 and inner[0] == 0:
                host_len = _u16(inner, 1)
                raw_host = inner[3 : 3 + host_len]
                try:
                    analysis.sni = raw_host.decode("idna")
                except (UnicodeError, ValueError):
                    analysis.sni = raw_host.decode("ascii", errors="replace")
        elif name == "supported_versions" and ext_body:
            count = ext_body[0]
            for offset in range(1, min(1 + count, len(ext_body)) - 1, 2):
                value = _u16(ext_body, offset)
                if value in GREASE_VALUES:
                    continue
                offered.add(version_name(value))
        elif name == "supported_groups" and len(ext_body) >= 2:
            list_len = _u16(ext_body, 0)
            for offset in range(2, min(2 + list_len, len(ext_body)) - 1, 2):
                gid = _u16(ext_body, offset)
                if gid in GREASE_VALUES:
                    continue
                analysis.supported_groups.append(NAMED_GROUPS.get(gid, f"group-0x{gid:04X}"))
        elif name == "signature_algorithms" and len(ext_body) >= 2:
            list_len = _u16(ext_body, 0)
            for offset in range(2, min(2 + list_len, len(ext_body)) - 1, 2):
                sid = _u16(ext_body, offset)
                analysis.signature_algorithms.append(
                    SIGNATURE_SCHEMES.get(sid, f"sigalg-0x{sid:04X}")
                )
        elif name == "application_layer_protocol_negotiation" and len(ext_body) >= 3:
            list_len = _u16(ext_body, 0)
            offset = 2
            while offset < min(2 + list_len, len(ext_body)):
                proto_len = ext_body[offset]
                analysis.alpn_offered.append(
                    ext_body[offset + 1 : offset + 1 + proto_len].decode("ascii", "replace")
                )
                offset += 1 + proto_len
        elif name == "renegotiation_info":
            analysis.renegotiation_info = True
        elif name == "session_ticket" and ext_body:
            analysis.session_reuse = "client_offered_ticket"

    ordered = [
        v
        for v in ("SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3")
        if v in offered
    ]
    analysis.offered_versions = ordered or sorted(offered)
    if session_id_len and analysis.session_reuse == UNAVAILABLE:
        analysis.session_reuse = "client_offered_session_id"


def _parse_server_hello(body: bytes, analysis: HandshakeAnalysis) -> None:
    if len(body) < 38:
        analysis.note("ServerHello truncated")
        return
    analysis.server_hello_seen = True
    legacy_version = _u16(body, 0)
    pos = 2 + 32
    session_id_len = body[pos]
    pos += 1
    server_session_id = body[pos : pos + session_id_len]
    pos += session_id_len
    if pos + 3 > len(body):
        analysis.note("ServerHello truncated before cipher suite")
        return
    cipher_id = _u16(body, pos)
    pos += 2
    compression = body[pos]
    pos += 1

    info = cipher_suite_info(cipher_id)
    analysis.negotiated_cipher_id = cipher_id
    analysis.negotiated_cipher_suite = info.name
    analysis.negotiated_cipher_info = info
    analysis.key_exchange = info.key_exchange
    analysis.authentication = info.authentication
    analysis.encryption_algorithm = info.encryption
    analysis.mac_algorithm = info.mac
    analysis.forward_secrecy = info.forward_secrecy
    analysis.compression_methods = [_COMPRESSION_NAMES.get(compression, f"unknown-{compression}")]

    negotiated = version_name(legacy_version)
    source = "server_hello.legacy_version"
    for ext_type, ext_body in _parse_extensions(body, pos):
        name = EXTENSION_NAMES.get(ext_type)
        if name == "supported_versions" and len(ext_body) >= 2:
            negotiated = version_name(_u16(ext_body, 0))
            source = "server_hello.supported_versions"
        elif name == "key_share" and len(ext_body) >= 2:
            gid = _u16(ext_body, 0)
            analysis.negotiated_group = NAMED_GROUPS.get(gid, f"group-0x{gid:04X}")
        elif name == "application_layer_protocol_negotiation" and len(ext_body) >= 3:
            proto_len = ext_body[2]
            analysis.alpn_selected = ext_body[3 : 3 + proto_len].decode("ascii", "replace")
        elif name == "renegotiation_info":
            analysis.renegotiation_info = True
        elif name == "session_ticket":
            analysis.session_reuse = "server_issued_ticket"

    analysis.negotiated_version = negotiated
    analysis.version_source = source
    if server_session_id and analysis.session_reuse in (UNAVAILABLE, "client_offered_session_id"):
        analysis.session_reuse = "server_returned_session_id"

    if info.tls13:
        analysis.key_exchange = analysis.negotiated_group or "negotiated(key_share)"
        analysis.forward_secrecy = "yes"


def _parse_server_key_exchange(body: bytes, analysis: HandshakeAnalysis) -> None:
    """Read the named curve from an ECDHE ServerKeyExchange (RFC 4492 §5.4).

    On TLS 1.2 the negotiated group travels here in the clear, so it is
    genuinely observable — reporting it as unavailable would understate what
    the capture shows.
    """
    if len(body) < 3 or analysis.negotiated_group:
        return
    # Only an EC key exchange carries ServerECDHParams. A finite-field DHE
    # ServerKeyExchange starts with the prime p, whose first bytes must not be
    # mistaken for a curve identifier.
    if (analysis.key_exchange or "").upper() not in {"ECDHE", "ECDH"}:
        return
    if body[0] != 3:  # curve_type: 3 = named_curve
        return
    group_id = _u16(body, 1)
    analysis.negotiated_group = NAMED_GROUPS.get(group_id, f"group-0x{group_id:04X}")


def _parse_certificate(body: bytes, analysis: HandshakeAnalysis) -> None:
    if len(body) < 3:
        analysis.note("Certificate message truncated")
        return
    list_len = _u24(body, 0)
    pos = 3
    end = min(3 + list_len, len(body))
    while pos + 3 <= end:
        cert_len = _u24(body, pos)
        pos += 3
        if pos + cert_len > len(body):
            analysis.note("certificate entry extends past captured bytes")
            break
        analysis.certificate_der.append(body[pos : pos + cert_len])
        pos += cert_len


def _collect_alerts(records, direction: str, analysis: HandshakeAnalysis) -> None:
    for record in records:
        if record.content_type != RECORD_ALERT or len(record.payload) < 2:
            continue
        level, description = record.payload[0], record.payload[1]
        analysis.alerts.append(
            TLSAlert(
                level=ALERT_LEVELS.get(level, f"unknown-{level}"),
                description=ALERT_DESCRIPTIONS.get(description, f"unknown-{description}"),
                code=description,
                direction=direction,
            )
        )


def analyze_handshake(client_bytes: bytes, server_bytes: bytes) -> HandshakeAnalysis:
    """Parse both directions of a (possibly partial) TLS handshake."""
    analysis = HandshakeAnalysis()

    client_scan: RecordScan = parse_records(client_bytes)
    server_scan: RecordScan = parse_records(server_bytes)
    analysis.client_scan_status = client_scan.status
    analysis.server_scan_status = server_scan.status

    if client_scan.sslv2_client_hello:
        analysis.sslv2_client_hello = True
        analysis.client_hello_seen = True
        analysis.client_max_version = "SSL2.0"
        analysis.offered_versions = ["SSL2.0"]
        analysis.note("SSLv2-format ClientHello: fields beyond the version are not decoded")

    if client_scan.records:
        analysis.record_version = client_scan.records[0].version_name
        messages, truncated = _reassemble_handshake(client_scan.records)
        if truncated:
            analysis.note("client handshake bytes end mid-message")
        for msg_type, body in messages:
            if HANDSHAKE_TYPES.get(msg_type) == "client_hello":
                _parse_client_hello(body, analysis)
    if client_scan.status == "malformed":
        analysis.note(f"client record layer malformed: {client_scan.detail}")

    if server_scan.records:
        messages, truncated = _reassemble_handshake(server_scan.records)
        if truncated:
            analysis.note("server handshake bytes end mid-message")
        for msg_type, body in messages:
            kind = HANDSHAKE_TYPES.get(msg_type)
            if kind == "server_hello":
                _parse_server_hello(body, analysis)
            elif kind == "certificate":
                _parse_certificate(body, analysis)
            elif kind == "server_key_exchange":
                _parse_server_key_exchange(body, analysis)
    if server_scan.status == "malformed":
        analysis.note(f"server record layer malformed: {server_scan.detail}")

    _collect_alerts(client_scan.records, "client", analysis)
    _collect_alerts(server_scan.records, "server", analysis)

    is_tls13 = analysis.negotiated_version == "TLS1.3"
    server_ccs = any(r.content_type == RECORD_CHANGE_CIPHER_SPEC for r in server_scan.records)
    client_ccs = any(r.content_type == RECORD_CHANGE_CIPHER_SPEC for r in client_scan.records)
    app_data = any(
        r.content_type == RECORD_APPLICATION_DATA
        for r in (*client_scan.records, *server_scan.records)
    )
    analysis.handshake_complete = bool(
        analysis.server_hello_seen and (app_data or (server_ccs and client_ccs))
    )

    if is_tls13:
        analysis.certificate_visibility = REQUIRES_KEYLOG
        analysis.note(
            "TLS 1.3 encrypts the server Certificate message; certificate details are "
            "not passively observable without key material"
        )
    elif analysis.certificate_der:
        analysis.certificate_visibility = OBSERVABLE
    elif analysis.server_hello_seen:
        analysis.certificate_visibility = INCONCLUSIVE
        analysis.note(
            "ServerHello observed but no Certificate message was captured "
            "(session resumption, truncated capture, or anonymous key exchange)"
        )
    else:
        analysis.certificate_visibility = UNAVAILABLE

    fatal_alert = any(alert.level == "fatal" for alert in analysis.alerts)

    def mark(value, present: str = OBSERVABLE) -> str:
        if value in (None, [], "", UNAVAILABLE):
            return INCONCLUSIVE if analysis.client_hello_seen else UNAVAILABLE
        return present

    analysis.field_availability = {
        "offered_versions": mark(analysis.offered_versions),
        "negotiated_version": (
            OBSERVABLE
            if analysis.negotiated_version
            else (INCONCLUSIVE if fatal_alert or analysis.client_hello_seen else UNAVAILABLE)
        ),
        "offered_cipher_suites": mark(analysis.offered_cipher_suites),
        "negotiated_cipher_suite": mark(analysis.negotiated_cipher_suite),
        "key_exchange": mark(analysis.key_exchange),
        "signature_algorithms": mark(analysis.signature_algorithms),
        "peer_signature_algorithm": (
            REQUIRES_KEYLOG if is_tls13 else mark(analysis.peer_signature_algorithm)
        ),
        "supported_groups": mark(analysis.supported_groups),
        "negotiated_group": (
            OBSERVABLE
            if analysis.negotiated_group
            else (REQUIRES_KEYLOG if is_tls13 else UNAVAILABLE)
        ),
        "alpn": mark(analysis.alpn_selected or analysis.alpn_offered),
        "sni": mark(analysis.sni),
        "session_reuse": mark(analysis.session_reuse),
        "forward_secrecy": mark(analysis.forward_secrecy),
        "certificates": analysis.certificate_visibility,
        "handshake_completion": OBSERVABLE if analysis.handshake_complete else INCONCLUSIVE,
    }

    if analysis.negotiated_version and analysis.offered_versions:
        best_offered = max(analysis.offered_versions, key=version_rank)
        if version_rank(analysis.negotiated_version) < version_rank(best_offered):
            analysis.note(
                f"server selected {analysis.negotiated_version} while the client offered up to "
                f"{best_offered}"
            )
    return analysis

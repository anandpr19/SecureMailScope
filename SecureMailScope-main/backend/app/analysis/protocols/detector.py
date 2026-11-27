"""Email-protocol identification and dispatch.

Identification is *behavioural first*: a conversation is classified by what the
endpoints actually say, so SMTP on 2525 or IMAP on 1143 is still recognised.
Port numbers only break ties, or supply a hint when the whole conversation is
encrypted from the first byte and no cleartext behaviour exists to observe.
"""

from __future__ import annotations

from app.analysis.protocols import imap, pop3, smtp
from app.analysis.protocols.lines import LineEvent, extract_lines
from app.analysis.protocols.starttls import (
    ProtocolAnalysis,
    bytes_from,
    find_tls_start,
    resolve_encryption_state,
)
from app.analysis.tcp_reassembly import TCPSession

IMPLICIT_TLS_PORTS = {465: "smtp", 993: "imap", 995: "pop3"}
CLEARTEXT_PORTS = {25: "smtp", 587: "smtp", 2525: "smtp", 143: "imap", 110: "pop3"}

BEHAVIOURAL_THRESHOLD = 0.45
_HANDLERS = {"smtp": smtp, "imap": imap, "pop3": pop3}


def _port_hint(session: TCPSession) -> tuple[str | None, bool]:
    """Return ``(protocol_or_None, implicit_tls_port)``."""
    for port in (session.server_port, session.client_port):
        if port in IMPLICIT_TLS_PORTS:
            return IMPLICIT_TLS_PORTS[port], True
        if port in CLEARTEXT_PORTS:
            return CLEARTEXT_PORTS[port], False
    return None, False


def _cleartext_lines(session: TCPSession, analysis: ProtocolAnalysis) -> list[LineEvent]:
    """Lines observed strictly before TLS begins in each direction."""
    events = extract_lines(session)
    limits = {"c2s": analysis.tls_start_c2s, "s2c": analysis.tls_start_s2c}
    result = []
    for event in events:
        limit = limits[event.direction]
        if limit is not None and event.offset >= limit:
            continue
        result.append(event)
    return result


def identify_and_analyze(session: TCPSession) -> ProtocolAnalysis:
    analysis = ProtocolAnalysis()

    tls_c2s, source_c2s = find_tls_start(session.client_to_server)
    tls_s2c, source_s2c = find_tls_start(session.server_to_client)
    analysis.tls_start_c2s = tls_c2s
    analysis.tls_start_s2c = tls_s2c
    analysis.tls_start_source = source_c2s if source_c2s != "none" else source_s2c

    client_runs = session.client_to_server.runs
    client_stream_start = client_runs[0].offset if client_runs else 0
    implicit = tls_c2s is not None and tls_c2s <= client_stream_start

    events = _cleartext_lines(session, analysis)
    scores = {name: module.score(events) for name, module in _HANDLERS.items()}
    best_name, (best_score, best_reasons) = max(scores.items(), key=lambda kv: kv[1][0])
    hint, hint_implicit = _port_hint(session)

    if best_score >= BEHAVIOURAL_THRESHOLD:
        analysis.protocol = best_name
        if hint == best_name:
            analysis.evidence = "port+payload"
            analysis.confidence = min(1.0, best_score + 0.15)
        else:
            analysis.evidence = "payload"
            analysis.confidence = best_score
            if hint and hint != best_name:
                analysis.note(
                    f"behaviour matches {best_name} although port "
                    f"{session.server_port} conventionally carries {hint}"
                )
            elif not hint:
                analysis.note(
                    f"{best_name} identified purely from protocol behaviour on "
                    f"non-standard port {session.server_port}"
                )
        analysis.indicators["behavioural_reasons"] = best_reasons
    elif implicit and hint:
        analysis.protocol = hint
        analysis.evidence = "port_only_encrypted"
        analysis.confidence = 0.6
        analysis.note(
            "session is encrypted from the first byte; protocol attributed from the "
            f"well-known port {session.server_port} because no cleartext behaviour is observable"
        )
    elif hint:
        analysis.protocol = hint
        analysis.evidence = "port"
        analysis.confidence = 0.35
        analysis.note(
            "insufficient protocol behaviour observed; classification rests on the "
            f"well-known port {session.server_port} alone"
        )
    else:
        analysis.protocol = "unknown"
        analysis.evidence = "none"
        analysis.confidence = 0.0

    analysis.indicators["protocol_scores"] = {
        name: round(value, 3) for name, (value, _) in scores.items()
    }
    analysis.indicators["implicit_tls_port"] = hint_implicit

    if analysis.protocol in _HANDLERS and not implicit:
        _HANDLERS[analysis.protocol].analyze(events, analysis)

    resolve_encryption_state(analysis, implicit=implicit)

    if implicit and hint_implicit is False and analysis.protocol != "unknown":
        analysis.note(
            f"implicit TLS observed on port {session.server_port}, which is not a "
            "registered implicit-TLS port for this protocol"
        )
    return analysis


def tls_payloads(session: TCPSession, analysis: ProtocolAnalysis) -> tuple[bytes, bytes]:
    """Return the (client, server) byte ranges that carry TLS records."""
    client_runs = session.client_to_server.runs
    server_runs = session.server_to_client.runs
    start_c2s = analysis.tls_start_c2s
    start_s2c = analysis.tls_start_s2c
    if start_c2s is None and client_runs and analysis.encryption_state == "implicit_tls":
        start_c2s = client_runs[0].offset
    if start_s2c is None and server_runs and analysis.encryption_state == "implicit_tls":
        start_s2c = server_runs[0].offset
    return (
        bytes_from(session.client_to_server, start_c2s),
        bytes_from(session.server_to_client, start_s2c),
    )

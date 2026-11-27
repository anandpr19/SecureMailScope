"""POP3 state machine (RFC 1939, RFC 2595 STLS)."""

from __future__ import annotations

from app.analysis.protocols.lines import LineEvent
from app.analysis.protocols.starttls import ProtocolAnalysis, detect_stripping

COMMANDS = {
    "USER", "PASS", "APOP", "STAT", "LIST", "RETR", "DELE", "NOOP",
    "RSET", "QUIT", "TOP", "UIDL", "CAPA", "STLS", "AUTH",
}


def score(events: list[LineEvent]) -> tuple[float, list[str]]:
    reasons: list[str] = []
    value = 0.0
    server = [e for e in events if e.direction == "s2c"]
    client = [e for e in events if e.direction == "c2s"]
    if server and server[0].text.startswith("+OK"):
        value += 0.45
        reasons.append("server greeting begins with +OK")
    status_lines = sum(1 for e in server if e.text.startswith(("+OK", "-ERR")))
    if server and status_lines / max(len(server), 1) > 0.4:
        value += 0.2
        reasons.append("server uses +OK/-ERR status indicators")
    verbs = {e.upper.split(" ", 1)[0] for e in client if e.text}
    matched = verbs & COMMANDS
    if matched:
        value += min(0.35, 0.14 * len(matched))
        reasons.append(f"client verbs {sorted(matched)} are POP3 commands")
    return min(value, 1.0), reasons


def analyze(events: list[LineEvent], analysis: ProtocolAnalysis) -> None:
    saw_greeting = False
    pending: str | None = None
    in_capa = False
    capabilities: list[str] = []
    tls_active = False

    for event in events:
        if not event.text:
            continue
        if event.direction == "s2c":
            positive = event.text.startswith("+OK")
            negative = event.text.startswith("-ERR")

            if in_capa:
                if event.text.strip() == ".":
                    in_capa = False
                    analysis.capabilities = list(dict.fromkeys(capabilities))
                    upper = {c.upper() for c in analysis.capabilities}
                    if "STLS" in upper:
                        analysis.starttls_offered = True
                    analysis.auth_mechanisms = sorted(
                        c for c in analysis.capabilities if c.upper().startswith("SASL")
                    )
                    stripped = detect_stripping(analysis.capabilities)
                    if stripped:
                        analysis.indicators["starttls_capability_blanked"] = stripped
                        analysis.note(
                            "CAPA response contains blanked 'X' padding tokens "
                            f"({', '.join(stripped)}) - a known STLS-stripping signature"
                        )
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="capabilities",
                        detail="CAPA: " + ", ".join(analysis.capabilities[:20]),
                        encryption="cleartext",
                    )
                else:
                    capabilities.append(event.text.strip())
                continue

            if not saw_greeting and positive:
                saw_greeting = True
                analysis.server_banner = event.text
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="s2c",
                    event="server_greeting",
                    detail=event.text,
                    encryption="cleartext",
                )
                if "<" in event.text and ">" in event.text:
                    analysis.indicators["apop_challenge_offered"] = True
                continue

            if pending == "CAPA" and positive:
                in_capa = True
                capabilities = []
                pending = None
                continue

            if pending == "STLS":
                pending = None
                if positive:
                    analysis.starttls_accepted = True
                    analysis.expected_tls_start_s2c = event.end_offset
                    analysis.indicators["upgrade_transition"] = "pop3_stls_ok"
                    tls_active = True
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_accepted",
                        detail=event.text,
                        encryption="cleartext",
                    )
                else:
                    analysis.indicators["starttls_rejection_code"] = "-ERR"
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_rejected",
                        detail=event.text,
                        encryption="cleartext",
                    )
                    analysis.note("server refused STLS with -ERR")
                continue

            if pending in ("USER", "PASS", "APOP") and (positive or negative):
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="s2c",
                    event="auth_result",
                    detail=event.text,
                    encryption="cleartext",
                )
            pending = None
            continue

        verb = event.upper.split(" ", 1)[0]
        if verb not in COMMANDS:
            continue
        pending = verb
        if verb == "STLS":
            analysis.starttls_requested = True
            analysis.expected_tls_start_c2s = event.end_offset
            if not analysis.starttls_offered:
                analysis.indicators["starttls_requested_unadvertised"] = True
                analysis.note("client issued STLS although CAPA did not advertise it")
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="starttls_request",
                detail="STLS",
                encryption="cleartext",
            )
        elif verb in ("PASS", "APOP", "AUTH") and not tls_active:
            analysis.cleartext_auth_observed = True
            mechanism = verb if verb != "AUTH" else (
                event.upper.split(" ")[1] if len(event.upper.split(" ")) > 1 else "UNKNOWN"
            )
            analysis.indicators.setdefault("cleartext_auth_mechanisms", []).append(mechanism)
            analysis.indicators["cleartext_auth_reusable"] = mechanism in {
                "PASS", "PLAIN", "LOGIN", "EXTERNAL",
            }
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="cleartext_auth",
                detail=f"{verb} issued before any TLS upgrade (credential redacted)",
                encryption="cleartext",
            )
        elif verb in ("RETR", "TOP", "LIST", "UIDL", "DELE") and not tls_active:
            if not analysis.cleartext_transaction_observed:
                analysis.cleartext_transaction_observed = True
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="c2s",
                    event="cleartext_transaction",
                    detail=f"{verb} issued on an unencrypted channel",
                    encryption="cleartext",
                )

    if pending == "STLS":
        analysis.indicators["starttls_response_missing"] = True
        analysis.note("STLS was issued but no server reply was captured")

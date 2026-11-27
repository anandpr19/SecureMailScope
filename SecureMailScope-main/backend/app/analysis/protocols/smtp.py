"""SMTP / ESMTP state machine (RFC 5321, RFC 3207)."""

from __future__ import annotations

import re

from app.analysis.protocols.lines import LineEvent
from app.analysis.protocols.starttls import ProtocolAnalysis, detect_stripping

RESPONSE = re.compile(r"^(\d{3})([ -])(.*)$")
COMMANDS = {
    "HELO", "EHLO", "MAIL", "RCPT", "DATA", "RSET", "VRFY", "EXPN",
    "NOOP", "QUIT", "STARTTLS", "AUTH", "BDAT", "HELP",
}
CLEARTEXT_MECHANISMS = {"PLAIN", "LOGIN", "EXTERNAL"}


def score(events: list[LineEvent]) -> tuple[float, list[str]]:
    """Behavioural likelihood that this conversation is SMTP."""
    reasons: list[str] = []
    value = 0.0
    server = [e for e in events if e.direction == "s2c"]
    client = [e for e in events if e.direction == "c2s"]
    if server and server[0].text.startswith("220"):
        value += 0.45
        reasons.append("server greeting begins with 220")
    responses = sum(1 for e in server if RESPONSE.match(e.text))
    if server and responses / max(len(server), 1) > 0.7:
        value += 0.2
        reasons.append("server lines use 3-digit reply codes")
    verbs = {e.upper.split(" ", 1)[0].split("\t", 1)[0] for e in client if e.text}
    matched = verbs & COMMANDS
    if matched:
        value += min(0.35, 0.12 * len(matched))
        reasons.append(f"client verbs {sorted(matched)} are SMTP commands")
    if any(e.upper.startswith(("EHLO ", "HELO ")) for e in client):
        value += 0.15
        reasons.append("EHLO/HELO greeting observed")
    return min(value, 1.0), reasons


def analyze(events: list[LineEvent], analysis: ProtocolAnalysis) -> None:
    saw_greeting = False
    pending_starttls = False
    awaiting_ehlo_response = False
    capability_block: list[str] = []
    tls_active = False

    for event in events:
        if not event.text:
            continue
        if event.direction == "s2c":
            match = RESPONSE.match(event.text)
            if not match:
                continue
            code, sep, rest = match.group(1), match.group(2), match.group(3)
            if not saw_greeting and code == "220":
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
                continue

            if code == "250" and awaiting_ehlo_response:
                token = rest.strip()
                if token:
                    capability_block.append(token)
                    upper = token.upper()
                    if upper == "STARTTLS" or upper.startswith("STARTTLS"):
                        analysis.starttls_offered = True
                    if upper.startswith("AUTH"):
                        analysis.auth_mechanisms = sorted(
                            {m for m in token.split()[1:] if m}
                        )
                if sep == " ":
                    awaiting_ehlo_response = False
                    analysis.capabilities = list(dict.fromkeys(capability_block))
                    stripped = detect_stripping(capability_block)
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="capabilities",
                        detail="EHLO capabilities: " + ", ".join(analysis.capabilities[:20]),
                        encryption="cleartext",
                    )
                    if stripped:
                        analysis.indicators["starttls_capability_blanked"] = stripped
                        analysis.note(
                            "EHLO capability list contains blanked 'X' padding tokens "
                            f"({', '.join(stripped)}) - a known STARTTLS-stripping signature"
                        )
                    capability_block = []
                continue

            if pending_starttls:
                pending_starttls = False
                if code == "220":
                    analysis.starttls_accepted = True
                    analysis.expected_tls_start_s2c = event.end_offset
                    analysis.indicators["upgrade_transition"] = "smtp_220_ready"
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_accepted",
                        detail=event.text,
                        encryption="cleartext",
                    )
                    tls_active = True
                else:
                    analysis.indicators["starttls_rejection_code"] = code
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_rejected",
                        detail=event.text,
                        encryption="cleartext",
                    )
                    analysis.note(f"server refused STARTTLS with reply code {code}")
                continue

            if code in ("235", "535", "534", "538") and not tls_active:
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="s2c",
                    event="auth_result",
                    detail=event.text,
                    encryption="cleartext",
                )
            continue

        verb = event.upper.split(" ", 1)[0]
        if verb == "STARTTLS":
            analysis.starttls_requested = True
            pending_starttls = True
            analysis.expected_tls_start_c2s = event.end_offset
            if not analysis.starttls_offered:
                analysis.indicators["starttls_requested_unadvertised"] = True
                analysis.note(
                    "client issued STARTTLS although the EHLO response did not advertise it"
                )
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="starttls_request",
                detail="STARTTLS",
                encryption="cleartext",
            )
        elif verb == "AUTH" and not tls_active:
            mechanism = event.upper.split(" ")[1] if len(event.upper.split(" ")) > 1 else ""
            analysis.cleartext_auth_observed = True
            analysis.indicators.setdefault("cleartext_auth_mechanisms", []).append(mechanism)
            analysis.indicators["cleartext_auth_reusable"] = mechanism in CLEARTEXT_MECHANISMS
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="cleartext_auth",
                detail=f"AUTH {mechanism} issued before any TLS upgrade (credential redacted)",
                encryption="cleartext",
            )
        elif verb in ("MAIL", "RCPT", "DATA", "BDAT") and not tls_active:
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
        elif verb in ("EHLO", "HELO"):
            awaiting_ehlo_response = True
            capability_block = []
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="ehlo",
                detail=event.text,
                encryption="cleartext",
            )

    if pending_starttls:
        analysis.indicators["starttls_response_missing"] = True
        analysis.note("STARTTLS was issued but no server reply was captured")

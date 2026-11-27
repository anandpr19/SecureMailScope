"""IMAP4rev1 state machine (RFC 3501, RFC 2595)."""

from __future__ import annotations

import re

from app.analysis.protocols.lines import LineEvent
from app.analysis.protocols.starttls import ProtocolAnalysis, detect_stripping

TAGGED = re.compile(r"^(?P<tag>[A-Za-z0-9._-]+)\s+(?P<rest>.*)$")
STATUS = re.compile(r"^(OK|NO|BAD|PREAUTH|BYE)\b(?P<text>.*)$", re.IGNORECASE)
COMMANDS = {
    "CAPABILITY", "NOOP", "LOGOUT", "STARTTLS", "AUTHENTICATE", "LOGIN",
    "SELECT", "EXAMINE", "LIST", "LSUB", "STATUS", "FETCH", "SEARCH",
    "APPEND", "CREATE", "DELETE", "RENAME", "SUBSCRIBE", "UID", "IDLE",
}


def _extract_capabilities(text: str) -> list[str] | None:
    """Pull the capability list out of an untagged or bracketed response.

    Handles both forms defined by RFC 3501:
      ``* CAPABILITY IMAP4rev1 STARTTLS``
      ``* OK [CAPABILITY IMAP4rev1 STARTTLS] server ready``
    """
    upper = text.upper()
    index = upper.find("CAPABILITY")
    if index == -1:
        return None
    prefix = text[:index]
    if not (prefix.endswith("[") or prefix.strip() == "*"):
        return None
    remainder = text[index + len("CAPABILITY") :]
    if "]" in remainder:
        remainder = remainder.split("]", 1)[0]
    return [token for token in remainder.split() if token]


def score(events: list[LineEvent]) -> tuple[float, list[str]]:
    reasons: list[str] = []
    value = 0.0
    server = [e for e in events if e.direction == "s2c"]
    client = [e for e in events if e.direction == "c2s"]
    if server and server[0].upper.startswith(("* OK", "* PREAUTH", "* BYE")):
        value += 0.45
        reasons.append("untagged server greeting (* OK/PREAUTH/BYE)")
    untagged = sum(1 for e in server if e.text.startswith("* "))
    if untagged >= 1:
        value += 0.15
        reasons.append(f"{untagged} untagged server responses")
    tagged_client = 0
    verbs: set[str] = set()
    for event in client:
        match = TAGGED.match(event.text)
        if match:
            verb = match.group("rest").split(" ", 1)[0].upper()
            if verb in COMMANDS:
                tagged_client += 1
                verbs.add(verb)
    if tagged_client:
        value += min(0.4, 0.14 * len(verbs))
        reasons.append(f"tagged client commands {sorted(verbs)}")
    return min(value, 1.0), reasons


def analyze(events: list[LineEvent], analysis: ProtocolAnalysis) -> None:
    pending: dict[str, str] = {}
    tls_active = False
    saw_greeting = False

    for event in events:
        if not event.text:
            continue
        if event.direction == "s2c":
            if not saw_greeting and event.text.startswith("*"):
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
            caps = _extract_capabilities(event.text)
            if caps is not None:
                analysis.capabilities = list(dict.fromkeys(caps))
                upper_caps = {c.upper() for c in analysis.capabilities}
                if "STARTTLS" in upper_caps:
                    analysis.starttls_offered = True
                analysis.auth_mechanisms = sorted(
                    c for c in analysis.capabilities if c.upper().startswith("AUTH=")
                )
                if "LOGINDISABLED" in upper_caps:
                    analysis.indicators["logindisabled"] = True
                stripped = detect_stripping(analysis.capabilities)
                if stripped:
                    analysis.indicators["starttls_capability_blanked"] = stripped
                    analysis.note(
                        "CAPABILITY response contains blanked 'X' padding tokens "
                        f"({', '.join(stripped)}) - a known STARTTLS-stripping signature"
                    )
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="s2c",
                    event="capabilities",
                    detail="CAPABILITY: " + ", ".join(analysis.capabilities[:20]),
                    encryption="cleartext",
                )

            match = TAGGED.match(event.text)
            if not match:
                continue
            tag = match.group("tag")
            if tag == "*" or tag == "+":
                continue
            status_match = STATUS.match(match.group("rest"))
            if not status_match:
                continue
            status = status_match.group(1).upper()
            command = pending.pop(tag, None)
            if command == "STARTTLS":
                if status == "OK":
                    analysis.starttls_accepted = True
                    analysis.expected_tls_start_s2c = event.end_offset
                    analysis.indicators["upgrade_transition"] = "imap_tagged_ok"
                    tls_active = True
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_accepted",
                        detail=f"{tag} {status} - matching tagged success response",
                        encryption="cleartext",
                    )
                else:
                    analysis.indicators["starttls_rejection_code"] = status
                    analysis.add(
                        timestamp=event.timestamp,
                        packet_index=event.packet_index,
                        direction="s2c",
                        event="starttls_rejected",
                        detail=event.text,
                        encryption="cleartext",
                    )
                    analysis.note(f"server refused STARTTLS with tagged {status} response")
            elif command in ("LOGIN", "AUTHENTICATE") and not tls_active:
                analysis.add(
                    timestamp=event.timestamp,
                    packet_index=event.packet_index,
                    direction="s2c",
                    event="auth_result",
                    detail=f"{tag} {status}",
                    encryption="cleartext",
                )
            continue

        match = TAGGED.match(event.text)
        if not match:
            continue
        tag = match.group("tag")
        parts = match.group("rest").split(" ", 1)
        verb = parts[0].upper()
        if verb not in COMMANDS:
            continue
        pending[tag] = verb
        if verb == "STARTTLS":
            analysis.starttls_requested = True
            analysis.expected_tls_start_c2s = event.end_offset
            analysis.indicators["starttls_tag"] = tag
            if not analysis.starttls_offered:
                analysis.indicators["starttls_requested_unadvertised"] = True
                analysis.note(
                    "client issued STARTTLS although CAPABILITY did not advertise it"
                )
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="starttls_request",
                detail=f"{tag} STARTTLS",
                encryption="cleartext",
            )
        elif verb in ("LOGIN", "AUTHENTICATE") and not tls_active:
            analysis.cleartext_auth_observed = True
            mechanism = "LOGIN" if verb == "LOGIN" else (
                match.group("rest").split(" ")[1].upper()
                if len(match.group("rest").split(" ")) > 1
                else "UNKNOWN"
            )
            analysis.indicators.setdefault("cleartext_auth_mechanisms", []).append(mechanism)
            analysis.indicators["cleartext_auth_reusable"] = mechanism in {
                "LOGIN", "PLAIN", "EXTERNAL",
            }
            analysis.add(
                timestamp=event.timestamp,
                packet_index=event.packet_index,
                direction="c2s",
                event="cleartext_auth",
                detail=f"{verb} issued before any TLS upgrade (credential redacted)",
                encryption="cleartext",
            )
        elif verb in ("SELECT", "FETCH", "APPEND", "SEARCH", "UID") and not tls_active:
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

    if "STARTTLS" in pending.values():
        analysis.indicators["starttls_response_missing"] = True
        analysis.note("STARTTLS was issued but no matching tagged response was captured")

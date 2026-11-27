"""Turn reassembled TCP runs into time-ordered, provenance-carrying lines."""

from __future__ import annotations

from dataclasses import dataclass

from app.analysis.redaction import redact_and_sanitize
from app.analysis.tcp_reassembly import DirectionStream, TCPSession

MAX_LINE_BYTES = 8192


@dataclass(slots=True)
class LineEvent:
    direction: str
    text: str
    upper: str
    offset: int
    end_offset: int
    packet_index: int
    timestamp: float
    run_index: int
    terminated: bool
    redacted: bool


def _split_run_lines(
    stream: DirectionStream, direction: str, sasl_state: dict
) -> list[LineEvent]:
    events: list[LineEvent] = []
    for run_index, run in enumerate(stream.runs):
        data = run.data
        position = 0
        while position < len(data):
            newline = data.find(b"\n", position)
            if newline == -1:
                chunk = data[position : position + MAX_LINE_BYTES]
                terminated = False
                consumed = len(chunk)
            else:
                chunk = data[position:newline]
                terminated = True
                consumed = newline - position + 1
            if chunk.endswith(b"\r"):
                chunk = chunk[:-1]

            raw_text = chunk.decode("utf-8", errors="replace")
            text, redacted = redact_and_sanitize(
                raw_text, in_sasl_exchange=sasl_state.get("active", False)
            )
            span = run.locate(position)
            events.append(
                LineEvent(
                    direction=direction,
                    text=text,
                    upper=text.upper(),
                    offset=run.offset + position,
                    end_offset=run.offset + position + consumed,
                    packet_index=span.packet_index if span else -1,
                    timestamp=span.timestamp if span else 0.0,
                    run_index=run_index,
                    terminated=terminated,
                    redacted=redacted,
                )
            )
            position += consumed
            if not terminated:
                break
    return events


def _merge_keys(events: list[LineEvent]) -> list[tuple[float, int]]:
    """Non-decreasing merge keys for one direction.

    A direction's lines are already in *stream* order. Their packet timestamps
    are not necessarily increasing, because a segment can arrive late and fill
    an earlier hole. Taking a running maximum gives "this line was complete no
    earlier than T", which is monotonic and therefore safe to merge on.
    """
    keys: list[tuple[float, int]] = []
    latest_time = float("-inf")
    latest_index = -1
    for event in events:
        latest_time = max(latest_time, event.timestamp)
        latest_index = max(latest_index, event.packet_index)
        keys.append((latest_time, latest_index))
    return keys


def extract_lines(session: TCPSession) -> list[LineEvent]:
    """Interleave both directions while preserving each one's stream order.

    Sorting all lines together by arrival time would reorder a direction's own
    bytes whenever segments arrive out of order - which would, for example,
    move a capability line after the terminating reply that closes the block.
    A two-way merge keeps each direction in the order the bytes actually
    appear in the reconstructed stream.
    """
    sasl_state = {"active": False}
    client = _split_run_lines(session.client_to_server, "c2s", sasl_state)
    server = _split_run_lines(session.server_to_client, "s2c", sasl_state)

    client_keys = _merge_keys(client)
    server_keys = _merge_keys(server)

    events: list[LineEvent] = []
    i = j = 0
    while i < len(client) or j < len(server):
        if j >= len(server):  # noqa: SIM114
            events.append(client[i])
            i += 1
        elif i >= len(client) or server_keys[j] <= client_keys[i]:
            events.append(server[j])
            j += 1
        else:
            events.append(client[i])
            i += 1

    in_sasl = False
    for event in events:
        if event.direction == "c2s" and (
            event.upper.startswith("AUTH ") or " AUTHENTICATE " in f" {event.upper} "
        ) or event.direction == "s2c" and event.text.startswith("334"):
            in_sasl = True
        elif event.direction == "s2c" and event.text[:1] in {"2", "5", "+", "-"}:
            in_sasl = False
        elif event.direction == "c2s" and in_sasl and not event.redacted:
            redacted_text, was_redacted = redact_and_sanitize(event.text, in_sasl_exchange=True)
            if was_redacted:
                event.text = redacted_text
                event.upper = redacted_text.upper()
                event.redacted = True
    return events

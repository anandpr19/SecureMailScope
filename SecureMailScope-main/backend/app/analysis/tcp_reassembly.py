"""Bidirectional TCP stream reconstruction.

Handles out-of-order arrival, retransmissions, exact duplicates, byte-range
overlaps, sequence-number wraparound, stream gaps and FIN/RST teardown for
both IPv4 and IPv6.

Reassembly deliberately preserves *runs* (maximal contiguous byte ranges)
instead of concatenating across a gap. Splicing over missing bytes would
silently fabricate protocol lines and TLS records that were never observed,
so every consumer sees the holes explicitly.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field

from app.analysis.pcap_reader import PacketRecord

SEQ_MOD = 1 << 32
_WRAP_HIGH = 0xC0000000
_WRAP_LOW = 0x40000000


@dataclass(slots=True)
class PacketSpan:
    """Maps a byte range inside a run back to the packet that carried it."""

    start: int
    end: int
    packet_index: int
    timestamp: float


@dataclass(slots=True)
class StreamRun:
    """A maximal contiguous byte range of one direction of a stream."""

    offset: int
    data: bytes
    spans: list[PacketSpan] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.offset + len(self.data)

    def locate(self, position: int) -> PacketSpan | None:
        """Return the packet span covering ``position`` (relative to run start)."""
        if not self.spans:
            return None
        starts = [span.start for span in self.spans]
        idx = bisect_right(starts, position) - 1
        if idx < 0:
            return self.spans[0]
        return self.spans[idx]


@dataclass(slots=True)
class _Segment:
    offset: int
    data: bytes
    packet_index: int
    timestamp: float


@dataclass(slots=True)
class DirectionStream:
    """One direction of a reconstructed TCP conversation."""

    isn: int | None = None
    isn_from_syn: bool = False
    runs: list[StreamRun] = field(default_factory=list)
    byte_count: int = 0
    packet_count: int = 0
    retransmissions: int = 0
    duplicates: int = 0
    out_of_order: int = 0
    overlaps: int = 0
    gaps: list[tuple[int, int]] = field(default_factory=list)
    fin_seen: bool = False
    rst_seen: bool = False
    syn_seen: bool = False

    _segments: list[_Segment] = field(default_factory=list, repr=False)
    _covered: dict[int, bytes] = field(default_factory=dict, repr=False)
    _max_offset: int = field(default=-1, repr=False)
    _wraps: int = field(default=0, repr=False)
    _last_raw_seq: int | None = field(default=None, repr=False)

    @property
    def data(self) -> bytes:
        """Concatenated observed bytes. Prefer :attr:`runs` when gaps exist."""
        return b"".join(run.data for run in self.runs)

    @property
    def has_gaps(self) -> bool:
        return bool(self.gaps)

    @property
    def missing_bytes(self) -> int:
        return sum(end - start for start, end in self.gaps)

    def _absolute(self, seq: int) -> int:
        """Convert a wire sequence number into a monotonic stream offset."""
        assert self.isn is not None
        if self._last_raw_seq is not None:
            if self._last_raw_seq > _WRAP_HIGH and seq < _WRAP_LOW:
                self._wraps += 1
            elif self._last_raw_seq < _WRAP_LOW and seq > _WRAP_HIGH and self._wraps > 0:
                self._wraps -= 1
        self._last_raw_seq = seq
        return ((seq - self.isn) & (SEQ_MOD - 1)) + self._wraps * SEQ_MOD

    def add(self, packet: PacketRecord) -> None:
        self.packet_count += 1
        if packet.syn and not packet.ack_flag:
            self.syn_seen = True
            self.isn = (packet.seq + 1) % SEQ_MOD
            self.isn_from_syn = True
            self._last_raw_seq = self.isn
        elif packet.syn and packet.ack_flag:
            self.syn_seen = True
            if not self.isn_from_syn:
                self.isn = (packet.seq + 1) % SEQ_MOD
                self.isn_from_syn = True
                self._last_raw_seq = self.isn
        if packet.fin:
            self.fin_seen = True
        if packet.rst:
            self.rst_seen = True

        payload = packet.payload
        if not payload:
            return

        if self.isn is None:
            self.isn = packet.seq
            self._last_raw_seq = packet.seq

        offset = self._absolute(packet.seq)
        end = offset + len(payload)

        previous = self._covered.get(offset)
        if previous is not None and previous == payload:
            self.duplicates += 1
            self.retransmissions += 1
            return
        if previous is not None:
            self.overlaps += 1
            self.retransmissions += 1
            return
        if offset < self._max_offset:
            if self._overlaps_existing(offset, end):
                self.retransmissions += 1
                self.overlaps += 1
                return
            self.out_of_order += 1

        self._covered[offset] = payload
        self._segments.append(
            _Segment(
                offset=offset,
                data=payload,
                packet_index=packet.index,
                timestamp=packet.timestamp,
            )
        )
        self._max_offset = max(self._max_offset, end)

    def _overlaps_existing(self, start: int, end: int) -> bool:
        for seg in self._segments:
            if seg.offset < end and start < seg.offset + len(seg.data):
                return True
        return False

    def finalize(self) -> None:
        """Collapse buffered segments into contiguous runs and record gaps."""
        self.runs = []
        self.gaps = []
        if not self._segments:
            return

        segments = sorted(self._segments, key=lambda s: (s.offset, s.packet_index))
        base = segments[0].offset
        buffer = bytearray()
        spans: list[PacketSpan] = []
        run_offset = base
        cursor = base

        for seg in segments:
            if seg.offset > cursor:
                if buffer:
                    self.runs.append(StreamRun(run_offset, bytes(buffer), spans))
                self.gaps.append((cursor, seg.offset))
                buffer = bytearray()
                spans = []
                run_offset = seg.offset
                cursor = seg.offset
            data = seg.data
            if seg.offset < cursor:
                trim = cursor - seg.offset
                if trim >= len(data):
                    continue
                data = data[trim:]
            span_start = len(buffer)
            buffer.extend(data)
            spans.append(
                PacketSpan(
                    start=span_start,
                    end=span_start + len(data),
                    packet_index=seg.packet_index,
                    timestamp=seg.timestamp,
                )
            )
            cursor += len(data)

        if buffer:
            self.runs.append(StreamRun(run_offset, bytes(buffer), spans))
        self.byte_count = sum(len(run.data) for run in self.runs)
        self._covered.clear()
        self._segments.clear()


@dataclass(slots=True)
class TCPSession:
    """A reconstructed bidirectional conversation."""

    stream_index: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    ip_version: int
    client_to_server: DirectionStream = field(default_factory=DirectionStream)
    server_to_client: DirectionStream = field(default_factory=DirectionStream)
    packets: list[PacketRecord] = field(default_factory=list)
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    first_packet_index: int | None = None
    last_packet_index: int | None = None
    saw_syn: bool = False
    saw_syn_ack: bool = False
    saw_client_ack: bool = False
    termination: str | None = None
    truncated_by_limit: bool = False

    @property
    def flow_key(self) -> str:
        return (
            f"{self.client_ip}:{self.client_port}-"
            f"{self.server_ip}:{self.server_port}"
        )

    @property
    def complete_handshake(self) -> bool:
        return self.saw_syn and self.saw_syn_ack

    @property
    def packet_count(self) -> int:
        return len(self.packets)

    @property
    def duration_seconds(self) -> float | None:
        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return round(self.last_timestamp - self.first_timestamp, 6)

    def direction_for(self, packet: PacketRecord) -> str:
        if packet.src_ip == self.client_ip and packet.src_port == self.client_port:
            return "c2s"
        return "s2c"

    def finalize(self) -> None:
        self.client_to_server.finalize()
        self.server_to_client.finalize()
        if self.client_to_server.rst_seen or self.server_to_client.rst_seen:
            self.termination = "rst"
        elif self.client_to_server.fin_seen and self.server_to_client.fin_seen:
            self.termination = "fin"
        elif self.client_to_server.fin_seen or self.server_to_client.fin_seen:
            self.termination = "half_close"
        else:
            self.termination = "incomplete"


_ORIENTATION_PORTS = {25, 110, 143, 465, 587, 993, 995, 2525, 80, 443}


class TCPReassembler:
    """Groups packets into sessions and reconstructs both directions."""

    def __init__(self, *, max_sessions: int = 20_000, max_bytes_per_direction: int = 4 << 20):
        self.max_sessions = max_sessions
        self.max_bytes_per_direction = max_bytes_per_direction
        self._sessions: dict[tuple, TCPSession] = {}
        self._order: list[tuple] = []
        self.dropped_sessions = 0

    @staticmethod
    def _canonical(packet: PacketRecord) -> tuple:
        a = (packet.src_ip, packet.src_port)
        b = (packet.dst_ip, packet.dst_port)
        return (a, b) if a <= b else (b, a)

    def _orient(self, packet: PacketRecord) -> tuple[str, int, str, int]:
        """Decide which endpoint is the client for a brand-new flow."""
        if packet.syn and not packet.ack_flag:
            return packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
        if packet.syn and packet.ack_flag:
            return packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port
        src_known = packet.src_port in _ORIENTATION_PORTS
        dst_known = packet.dst_port in _ORIENTATION_PORTS
        if dst_known and not src_known:
            return packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
        if src_known and not dst_known:
            return packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port
        if packet.src_port > packet.dst_port:
            return packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
        return packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port

    def add(self, packet: PacketRecord) -> None:
        key = self._canonical(packet)
        session = self._sessions.get(key)
        if session is None:
            if len(self._sessions) >= self.max_sessions:
                self.dropped_sessions += 1
                return
            client_ip, client_port, server_ip, server_port = self._orient(packet)
            session = TCPSession(
                stream_index=len(self._order),
                client_ip=client_ip,
                client_port=client_port,
                server_ip=server_ip,
                server_port=server_port,
                ip_version=packet.ip_version,
            )
            self._sessions[key] = session
            self._order.append(key)

        session.packets.append(packet)
        if session.first_timestamp is None:
            session.first_timestamp = packet.timestamp
            session.first_packet_index = packet.index
        session.last_timestamp = packet.timestamp
        session.last_packet_index = packet.index

        direction = session.direction_for(packet)
        if packet.syn and not packet.ack_flag and direction == "c2s":
            session.saw_syn = True
        if packet.syn and packet.ack_flag and direction == "s2c":
            session.saw_syn_ack = True
        if packet.ack_flag and not packet.syn and direction == "c2s":
            session.saw_client_ack = True

        stream = session.client_to_server if direction == "c2s" else session.server_to_client
        if stream._max_offset > self.max_bytes_per_direction:
            session.truncated_by_limit = True
            return
        stream.add(packet)

    def sessions(self) -> list[TCPSession]:
        result = []
        for key in self._order:
            session = self._sessions[key]
            session.finalize()
            result.append(session)
        return result


def reassemble(
    packets: list[PacketRecord],
    *,
    max_sessions: int = 20_000,
    max_bytes_per_direction: int = 4 << 20,
) -> tuple[list[TCPSession], int]:
    """Reassemble ``packets`` into sessions. Returns ``(sessions, dropped)``."""
    reassembler = TCPReassembler(
        max_sessions=max_sessions, max_bytes_per_direction=max_bytes_per_direction
    )
    for packet in packets:
        reassembler.add(packet)
    return reassembler.sessions(), reassembler.dropped_sessions

"""PCAP / PCAPNG ingestion.

Reads capture files from local disk only. No packet bytes ever leave the
process, and no network access is performed at any point.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import dpkt

from app.analysis.errors import (
    CaptureValidationError,
    EncryptedCaptureError,
    TruncatedCaptureError,
    UnsupportedCaptureError,
)

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": ("pcap", "big-endian", "microsecond"),
    b"\xd4\xc3\xb2\xa1": ("pcap", "little-endian", "microsecond"),
    b"\xa1\xb2\x3c\x4d": ("pcap", "big-endian", "nanosecond"),
    b"\x4d\x3c\xb2\xa1": ("pcap", "little-endian", "nanosecond"),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

_ENCRYPTED_OR_ARCHIVE_MAGICS = {
    b"PK\x03\x04": "zip archive",
    b"\x1f\x8b": "gzip stream",
    b"7z\xbc\xaf": "7-zip archive",
    b"Rar!": "rar archive",
    b"\xfd7zX": "xz stream",
}

LINKTYPE_NAMES = {
    0: "NULL/LOOPBACK",
    1: "EN10MB",
    9: "PPP",
    12: "RAW",
    101: "RAW",
    113: "LINUX_SLL",
    228: "IPV4",
    229: "IPV6",
    258: "PKTAP",
    276: "LINUX_SLL2",
}
# Covers what the standard capture command produces on each platform:
#   macOS   tcpdump -i en0        EN10MB        tcpdump -i any   PKTAP
#   Linux   tcpdump -i eth0       EN10MB        tcpdump -i any   LINUX_SLL / SLL2
#   Windows Wireshark/Npcap       EN10MB
#   any     loopback              NULL / EN10MB
SUPPORTED_LINKTYPES = {0, 1, 12, 101, 113, 228, 229, 258, 276}

# Apple PKTAP header: a variable-length preamble that wraps another link type.
# struct pktap_header { uint32 pth_length; uint32 pth_type_next;
#                       uint32 pth_dlt; char pth_ifname[24]; ... }
PKTAP_MIN_HEADER = 12
PKTAP_MAX_HEADER = 256

TCP_PROTO = 6


@dataclass(slots=True)
class PacketRecord:
    """A single TCP segment lifted out of the capture."""

    index: int
    timestamp: float
    ip_version: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    seq: int
    ack: int
    flags: int
    payload: bytes
    caplen: int
    wirelen: int

    @property
    def syn(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_SYN)

    @property
    def ack_flag(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_ACK)

    @property
    def fin(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_FIN)

    @property
    def rst(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_RST)


@dataclass(slots=True)
class CaptureMetadata:
    file_format: str
    link_type: str
    packet_count: int
    tcp_packet_count: int
    first_timestamp: float | None
    last_timestamp: float | None
    truncated: bool
    non_ip_packets: int
    decode_errors: int
    limit_reached: bool


def _ip_to_str(raw: bytes) -> str:
    import socket

    family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    return socket.inet_ntop(family, raw)


def sniff_format(path: Path) -> tuple[str, str]:
    """Return ``(format, description)`` or raise a validation error."""
    try:
        with path.open("rb") as handle:
            head = handle.read(8)
    except OSError as exc:  # pragma: no cover - filesystem failure
        raise CaptureValidationError("Capture file could not be opened", detail=str(exc)) from exc

    if len(head) < 4:
        raise CaptureValidationError(
            "Capture file is smaller than a valid file header (min 4 bytes)"
        )

    for magic, label in _ENCRYPTED_OR_ARCHIVE_MAGICS.items():
        if head.startswith(magic):
            raise EncryptedCaptureError(
                "Capture appears to be a compressed or encrypted container, not a raw capture",
                detail=f"detected {label}; decompress locally before uploading",
            )

    if head[:4] == PCAPNG_MAGIC:
        return "pcapng", "PCAP Next Generation"
    if head[:4] in PCAP_MAGICS:
        _, endian, precision = PCAP_MAGICS[head[:4]]
        return "pcap", f"libpcap ({endian}, {precision} timestamps)"

    raise UnsupportedCaptureError(
        "Unrecognised capture file magic",
        detail=f"leading bytes 0x{head[:4].hex()} match no supported pcap/pcapng signature",
    )


def scan_structure(path: Path, file_format: str) -> tuple[bool, int]:
    """Walk the file's record framing to detect truncation precisely.

    dpkt returns a short final record silently when a capture is cut inside a
    packet payload, so truncation is determined structurally here rather than
    inferred from a parse exception.

    Returns ``(truncated, complete_record_count)``.
    """
    data_size = path.stat().st_size
    with path.open("rb") as handle:
        if file_format == "pcap":
            header = handle.read(24)
            if len(header) < 24:
                return True, 0
            endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            position = 24
            count = 0
            while position < data_size:
                handle.seek(position)
                record = handle.read(16)
                if len(record) < 16:
                    return True, count
                incl_len = struct.unpack(endian + "I", record[8:12])[0]
                if incl_len > (1 << 26):
                    return True, count
                end = position + 16 + incl_len
                if end > data_size:
                    return True, count
                position = end
                count += 1
            return False, count

        first = handle.read(12)
        if len(first) < 12:
            return True, 0
        endian = "<" if first[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        position = 0
        count = 0
        while position < data_size:
            handle.seek(position)
            block_header = handle.read(8)
            if len(block_header) < 8:
                return True, count
            total_length = struct.unpack(endian + "I", block_header[4:8])[0]
            if total_length < 12 or total_length % 4 or total_length > (1 << 27):
                return True, count
            if position + total_length > data_size:
                return True, count
            position += total_length
            count += 1
        return False, count


def _open_reader(handle, file_format: str):
    try:
        if file_format == "pcapng":
            return dpkt.pcapng.Reader(handle)
        return dpkt.pcap.Reader(handle)
    except (ValueError, struct.error, dpkt.dpkt.NeedData) as exc:
        raise CaptureValidationError(
            "Capture header is malformed and could not be parsed", detail=str(exc)
        ) from exc


def _decode_pktap(buf: bytes):
    """Unwrap an Apple PKTAP record (macOS ``tcpdump -i any``).

    PKTAP is a preamble that carries its own length and the DLT of the packet
    that follows, so the inner frame is decoded with that DLT.
    """
    if len(buf) < PKTAP_MIN_HEADER:
        return None
    # The header is written in the capturing host's byte order. Length is small,
    # so whichever interpretation is plausible is the right one.
    for endian in ("<", ">"):
        header_length = struct.unpack(endian + "I", buf[:4])[0]
        if PKTAP_MIN_HEADER <= header_length <= min(PKTAP_MAX_HEADER, len(buf)):
            inner_dlt = struct.unpack(endian + "I", buf[8:12])[0]
            if inner_dlt == 258:  # guard against a malformed self-referential header
                return None
            return _decode_link_layer(buf[header_length:], inner_dlt)
    return None


def _decode_link_layer(buf: bytes, linktype: int):
    """Return the network-layer object, or ``None`` when it is not IP."""
    if linktype == 1:
        eth = dpkt.ethernet.Ethernet(buf)
        return eth.data
    if linktype in (12, 101, 228, 229):
        if not buf:
            return None
        version = buf[0] >> 4
        if version == 4:
            return dpkt.ip.IP(buf)
        if version == 6:
            return dpkt.ip6.IP6(buf)
        return None
    if linktype == 0:
        if len(buf) < 4:
            return None
        family = struct.unpack("<I", buf[:4])[0]
        if family in (2,):
            return dpkt.ip.IP(buf[4:])
        if family in (24, 28, 30):
            return dpkt.ip6.IP6(buf[4:])
        return None
    if linktype == 113:
        sll = dpkt.sll.SLL(buf)
        return sll.data
    if linktype == 276:
        sll = dpkt.sll2.SLL2(buf)
        return sll.data
    if linktype == 258:
        return _decode_pktap(buf)
    return None


def _extract_tcp(network_layer):
    """Walk IPv4/IPv6 (incl. simple extension headers) down to TCP."""
    if isinstance(network_layer, dpkt.ip.IP):
        if network_layer.p != TCP_PROTO:
            return None
        if getattr(network_layer, "offset", 0) != 0:
            return None
        tcp = network_layer.data
        if not isinstance(tcp, dpkt.tcp.TCP):
            return None
        return 4, _ip_to_str(network_layer.src), _ip_to_str(network_layer.dst), tcp
    if isinstance(network_layer, dpkt.ip6.IP6):
        payload = network_layer.data
        if not isinstance(payload, dpkt.tcp.TCP):
            return None
        return 6, _ip_to_str(network_layer.src), _ip_to_str(network_layer.dst), payload
    return None


def read_tcp_packets(
    path: Path,
    *,
    max_packets: int = 500_000,
) -> tuple[list[PacketRecord], CaptureMetadata]:
    """Parse a capture into TCP ``PacketRecord``s plus capture-level metadata."""
    file_format, _ = sniff_format(path)

    packets: list[PacketRecord] = []
    total = 0
    non_ip = 0
    decode_errors = 0
    first_ts: float | None = None
    last_ts: float | None = None
    limit_reached = False

    structurally_truncated, complete_records = scan_structure(path, file_format)
    truncated = structurally_truncated
    if complete_records == 0 and structurally_truncated:
        raise TruncatedCaptureError(
            "Capture is truncated before the first complete packet record",
            detail=f"file is {path.stat().st_size} bytes and holds no whole record",
        )

    with path.open("rb") as handle:
        reader = _open_reader(handle, file_format)
        linktype = int(getattr(reader, "datalink", lambda: 1)())
        if linktype not in SUPPORTED_LINKTYPES:
            raise UnsupportedCaptureError(
                "Capture uses an unsupported link-layer type",
                detail=f"linktype {linktype} ({LINKTYPE_NAMES.get(linktype, 'unknown')})",
            )

        iterator: Iterator = iter(reader)
        while True:
            try:
                item = next(iterator)
            except StopIteration:
                break
            except dpkt.dpkt.NeedData as exc:
                truncated = True
                if total == 0:
                    raise TruncatedCaptureError(
                        "Capture is truncated before the first complete packet record",
                        detail=str(exc),
                    ) from exc
                break
            except (ValueError, struct.error) as exc:
                truncated = True
                if total == 0:
                    raise CaptureValidationError(
                        "Capture body is malformed and no packets could be read",
                        detail=str(exc),
                    ) from exc
                break

            ts, buf = item[0], item[1]
            total += 1
            if first_ts is None:
                first_ts = ts
            last_ts = ts

            if total > max_packets:
                limit_reached = True
                total -= 1
                break
            if structurally_truncated and total > complete_records:
                total -= 1
                break

            try:
                network = _decode_link_layer(bytes(buf), linktype)
            except (dpkt.dpkt.UnpackError, struct.error, IndexError):
                decode_errors += 1
                continue

            if network is None:
                non_ip += 1
                continue

            try:
                extracted = _extract_tcp(network)
            except (dpkt.dpkt.UnpackError, struct.error, AttributeError, IndexError):
                decode_errors += 1
                continue

            if extracted is None:
                non_ip += 1
                continue

            ip_version, src, dst, tcp = extracted
            packets.append(
                PacketRecord(
                    index=total,
                    timestamp=float(ts),
                    ip_version=ip_version,
                    src_ip=src,
                    dst_ip=dst,
                    src_port=int(tcp.sport),
                    dst_port=int(tcp.dport),
                    seq=int(tcp.seq),
                    ack=int(tcp.ack),
                    flags=int(tcp.flags),
                    payload=bytes(tcp.data or b""),
                    caplen=len(buf),
                    wirelen=len(buf),
                )
            )

    if total == 0:
        raise CaptureValidationError("Capture contains no readable packet records")

    metadata = CaptureMetadata(
        file_format=file_format,
        link_type=LINKTYPE_NAMES.get(linktype, f"linktype-{linktype}"),
        packet_count=total,
        tcp_packet_count=len(packets),
        first_timestamp=first_ts,
        last_timestamp=last_ts,
        truncated=truncated,
        non_ip_packets=non_ip,
        decode_errors=decode_errors,
        limit_reached=limit_reached,
    )
    return packets, metadata

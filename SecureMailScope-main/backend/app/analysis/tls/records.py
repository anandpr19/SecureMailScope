"""TLS/SSL record-layer framing.

Operates on a raw byte run taken from a reassembled TCP direction. Parsing is
strictly bounds-checked: a short or malformed record ends the walk and is
reported, never guessed at.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from app.analysis.tls.constants import RECORD_TYPES, VERSION_NAMES

MAX_RECORD_LENGTH = 16384 + 2048
_VALID_RECORD_TYPES = set(RECORD_TYPES)
_PLAUSIBLE_RECORD_VERSIONS = {0x0300, 0x0301, 0x0302, 0x0303, 0x0304}


@dataclass(slots=True)
class TLSRecord:
    content_type: int
    content_type_name: str
    version: int
    version_name: str
    length: int
    payload: bytes
    offset: int
    complete: bool


@dataclass(slots=True)
class RecordScan:
    records: list[TLSRecord]
    status: str
    consumed: int
    sslv2_client_hello: bool = False
    detail: str | None = None


def looks_like_tls(data: bytes) -> bool:
    """Cheap check that ``data`` begins with a plausible TLS record header."""
    if len(data) < 5:
        return False
    ctype = data[0]
    version = struct.unpack("!H", data[1:3])[0]
    length = struct.unpack("!H", data[3:5])[0]
    return (
        ctype in _VALID_RECORD_TYPES
        and version in _PLAUSIBLE_RECORD_VERSIONS
        and 0 < length <= MAX_RECORD_LENGTH
    )


def looks_like_sslv2_client_hello(data: bytes) -> bool:
    """SSLv2 uses a 2-byte length header with the MSB set, then msg type 1."""
    if len(data) < 11:
        return False
    if not data[0] & 0x80:
        return False
    length = ((data[0] & 0x7F) << 8) | data[1]
    if not 9 <= length <= 32767:
        return False
    if data[2] != 0x01:
        return False
    client_version = struct.unpack("!H", data[3:5])[0]
    return client_version in (0x0002, 0x0300, 0x0301, 0x0302, 0x0303)


def parse_records(data: bytes, *, max_records: int = 4096) -> RecordScan:
    """Walk the TLS record layer from the start of ``data``."""
    if looks_like_sslv2_client_hello(data):
        return RecordScan(
            records=[],
            status="complete",
            consumed=0,
            sslv2_client_hello=True,
            detail="SSLv2-format ClientHello observed",
        )

    if not looks_like_tls(data):
        return RecordScan([], "not_tls", 0, detail="no TLS record header at stream position")

    records: list[TLSRecord] = []
    position = 0
    total = len(data)

    while position + 5 <= total and len(records) < max_records:
        ctype = data[position]
        version = struct.unpack("!H", data[position + 1 : position + 3])[0]
        length = struct.unpack("!H", data[position + 3 : position + 5])[0]

        if ctype not in _VALID_RECORD_TYPES or length > MAX_RECORD_LENGTH:
            return RecordScan(
                records,
                "malformed",
                position,
                detail=(
                    f"invalid record header at offset {position} "
                    f"(type={ctype}, length={length})"
                ),
            )

        body_start = position + 5
        body_end = body_start + length
        complete = body_end <= total
        payload = data[body_start : min(body_end, total)]
        records.append(
            TLSRecord(
                content_type=ctype,
                content_type_name=RECORD_TYPES.get(ctype, f"unknown-{ctype}"),
                version=version,
                version_name=VERSION_NAMES.get(version, f"UNKNOWN-0x{version:04X}"),
                length=length,
                payload=payload,
                offset=position,
                complete=complete,
            )
        )
        if not complete:
            return RecordScan(
                records, "truncated", position, detail="record body extends past captured bytes"
            )
        position = body_end

    if position < total:
        return RecordScan(records, "truncated", position, detail="trailing partial record header")
    return RecordScan(records, "complete", position)

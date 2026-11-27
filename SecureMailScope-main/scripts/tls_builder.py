"""Synthetic TLS/SSL message construction for fixture generation.

Builds byte-accurate handshake messages so the analyzer is exercised against
real wire format rather than an internal shortcut. Test data only - nothing
here is used at analysis time.
"""

from __future__ import annotations

import struct

VERSIONS = {
    "SSL3.0": 0x0300,
    "TLS1.0": 0x0301,
    "TLS1.1": 0x0302,
    "TLS1.2": 0x0303,
    "TLS1.3": 0x0304,
}


def _u8(value: int) -> bytes:
    return struct.pack("!B", value)


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _u24(value: int) -> bytes:
    return struct.pack("!I", value)[1:]


def _vector8(payload: bytes) -> bytes:
    return _u8(len(payload)) + payload


def _vector16(payload: bytes) -> bytes:
    return _u16(len(payload)) + payload


def record(content_type: int, version: str, payload: bytes) -> bytes:
    return _u8(content_type) + _u16(VERSIONS[version]) + _vector16(payload)


def handshake(msg_type: int, body: bytes) -> bytes:
    return _u8(msg_type) + _u24(len(body)) + body


def extension(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _vector16(body)


def ext_sni(hostname: str) -> bytes:
    name = hostname.encode("idna")
    entry = _u8(0) + _vector16(name)
    return extension(0, _vector16(entry))


def ext_supported_groups(group_ids: list[int]) -> bytes:
    body = b"".join(_u16(g) for g in group_ids)
    return extension(10, _vector16(body))


def ext_signature_algorithms(scheme_ids: list[int]) -> bytes:
    body = b"".join(_u16(s) for s in scheme_ids)
    return extension(13, _vector16(body))


def ext_alpn(protocols: list[str]) -> bytes:
    body = b"".join(_vector8(p.encode()) for p in protocols)
    return extension(16, _vector16(body))


def ext_client_supported_versions(versions: list[str]) -> bytes:
    body = b"".join(_u16(VERSIONS[v]) for v in versions)
    return extension(43, _vector8(body))


def ext_server_supported_version(version: str) -> bytes:
    return extension(43, _u16(VERSIONS[version]))


def ext_key_share_client(group_id: int, key_length: int = 32) -> bytes:
    entry = _u16(group_id) + _vector16(bytes(range(1, key_length + 1)))
    return extension(51, _vector16(entry))


def ext_key_share_server(group_id: int, key_length: int = 32) -> bytes:
    return extension(51, _u16(group_id) + _vector16(bytes(range(2, key_length + 2))))


def ext_renegotiation_info() -> bytes:
    return extension(65281, _vector8(b""))


def ext_session_ticket(payload: bytes = b"") -> bytes:
    return extension(35, payload)


def client_hello(
    *,
    legacy_version: str,
    cipher_ids: list[int],
    extensions: list[bytes],
    session_id: bytes = b"",
    random_seed: int = 0xA1,
) -> bytes:
    body = (
        _u16(VERSIONS[legacy_version])
        + bytes([(random_seed + i) & 0xFF for i in range(32)])
        + _vector8(session_id)
        + _vector16(b"".join(_u16(c) for c in cipher_ids))
        + _vector8(b"\x00")
        + _vector16(b"".join(extensions))
    )
    return handshake(1, body)


def server_hello(
    *,
    legacy_version: str,
    cipher_id: int,
    extensions: list[bytes],
    session_id: bytes = b"",
    random_seed: int = 0xB2,
) -> bytes:
    body = (
        _u16(VERSIONS[legacy_version])
        + bytes([(random_seed + i) & 0xFF for i in range(32)])
        + _vector8(session_id)
        + _u16(cipher_id)
        + _u8(0)
        + _vector16(b"".join(extensions))
    )
    return handshake(2, body)


def certificate_message(der_chain: list[bytes]) -> bytes:
    entries = b"".join(_u24(len(der)) + der for der in der_chain)
    return handshake(11, _u24(len(entries)) + entries)


_DEFAULT_SKE = b"\x03\x00\x1d\x20" + bytes(32) + b"\x08\x04\x00\x40" + bytes(64)


def server_key_exchange(payload: bytes = _DEFAULT_SKE) -> bytes:
    return handshake(12, payload)


def server_hello_done() -> bytes:
    return handshake(14, b"")


def client_key_exchange(payload: bytes = b"\x20" + bytes(32)) -> bytes:
    return handshake(16, payload)


def finished(seed: int = 0x33) -> bytes:
    return handshake(20, bytes([(seed + i) & 0xFF for i in range(12)]))


def change_cipher_spec(version: str) -> bytes:
    return record(20, version, b"\x01")


def alert(version: str, level: int, description: int) -> bytes:
    return record(21, version, _u8(level) + _u8(description))


def application_data(version: str, length: int = 64, seed: int = 0x77) -> bytes:
    return record(23, version, bytes([(seed + i) & 0xFF for i in range(length)]))


def sslv2_client_hello(cipher_specs: list[int]) -> bytes:
    """SSLv2-format ClientHello (2-byte length header, MSB set)."""
    specs = b"".join(struct.pack("!I", c)[1:] for c in cipher_specs)
    challenge = bytes(range(16))
    body = (
        _u8(1)
        + _u16(0x0002)
        + _u16(len(specs))
        + _u16(0)
        + _u16(len(challenge))
        + specs
        + challenge
    )
    header = struct.pack("!H", 0x8000 | len(body))
    return header + body

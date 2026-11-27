"""Capture ingestion: format detection, validation and error handling."""

from __future__ import annotations

import pytest

from app.analysis.errors import (
    CaptureValidationError,
    EncryptedCaptureError,
    UnsupportedCaptureError,
)
from app.analysis.pcap_reader import read_tcp_packets, sniff_format


def test_detects_libpcap_format(fixture_dir):
    fmt, description = sniff_format(fixture_dir / "smtp_starttls_success.pcap")
    assert fmt == "pcap"
    assert "libpcap" in description


def test_rejects_unknown_magic(fixture_dir):
    with pytest.raises(UnsupportedCaptureError) as exc:
        sniff_format(fixture_dir / "corrupt_header.pcap")
    assert exc.value.code == "capture_unsupported"
    assert "magic" in exc.value.message.lower()


def test_rejects_compressed_container(tmp_path):
    path = tmp_path / "capture.pcap"
    path.write_bytes(b"PK\x03\x04" + bytes(64))
    with pytest.raises(EncryptedCaptureError) as exc:
        sniff_format(path)
    assert exc.value.code == "capture_encrypted"


def test_rejects_file_shorter_than_header(tmp_path):
    path = tmp_path / "tiny.pcap"
    path.write_bytes(b"\xd4\xc3")
    with pytest.raises(CaptureValidationError):
        sniff_format(path)


def test_truncated_capture_yields_partial_packets_and_flags_truncation(fixture_dir):
    packets, metadata = read_tcp_packets(fixture_dir / "malformed_truncated.pcap")
    assert metadata.truncated is True
    assert packets, "a truncated capture should still yield the packets before the cut"


def test_packet_limit_is_enforced(fixture_dir):
    _, metadata = read_tcp_packets(fixture_dir / "mixed_soc_capture.pcap", max_packets=10)
    assert metadata.limit_reached is True
    assert metadata.packet_count == 10


def test_ipv6_sessions_are_parsed(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "imap_anon_cipher_ipv6.pcap")
    assert packets
    assert all(packet.ip_version == 6 for packet in packets)
    assert ":" in packets[0].src_ip


def test_metadata_records_capture_window(fixture_dir):
    _, metadata = read_tcp_packets(fixture_dir / "smtp_starttls_success.pcap")
    assert metadata.first_timestamp is not None
    assert metadata.last_timestamp >= metadata.first_timestamp
    assert metadata.link_type == "EN10MB"

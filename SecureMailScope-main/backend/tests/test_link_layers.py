"""Capture formats produced by the standard command on each platform.

    macOS    tcpdump -i en0   → EN10MB        tcpdump -i any → PKTAP
    Linux    tcpdump -i eth0  → EN10MB        tcpdump -i any → LINUX_SLL / SLL2
    Windows  Wireshark/Npcap  → EN10MB
    any      loopback         → NULL or EN10MB

A capture an analyst produced with the documented command must analyse, not be
rejected for its framing.
"""

from __future__ import annotations

import struct

import dpkt
import pytest
from pcap_builder import PcapBuilder, TCPFlow, wrap_pktap, wrap_sll, wrap_sll2

from app.analysis.errors import UnsupportedCaptureError
from app.analysis.pcap_reader import read_tcp_packets
from app.analysis.protocols.detector import identify_and_analyze
from app.analysis.tcp_reassembly import reassemble


def _conversation() -> PcapBuilder:
    builder = PcapBuilder()
    flow = TCPFlow(
        builder,
        client=("192.0.2.10", 40001),
        server=("198.51.100.5", 25),
        start_time=1767225600.0,
    )
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", b"250-mail.example.test Hello\r\n250 STARTTLS\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.teardown()
    return builder


def _strip_ethernet(frame: bytes) -> bytes:
    return bytes(dpkt.ethernet.Ethernet(frame).data)


def _null_loopback(frame: bytes) -> bytes:
    return struct.pack("<I", 2) + _strip_ethernet(frame)


CASES = {
    "en10mb": (dpkt.pcap.DLT_EN10MB, lambda frame: frame, "EN10MB"),
    "pktap": (258, wrap_pktap, "PKTAP"),
    "linux_sll": (113, lambda frame: wrap_sll(_strip_ethernet(frame)), "LINUX_SLL"),
    "linux_sll2": (276, lambda frame: wrap_sll2(_strip_ethernet(frame)), "LINUX_SLL2"),
    "null_loopback": (0, _null_loopback, "NULL/LOOPBACK"),
    "raw_ip": (101, _strip_ethernet, "RAW"),
}


def _rewrap(tmp_path, name: str):
    linktype, wrap, _ = CASES[name]
    source = _conversation()
    output = PcapBuilder(linktype=linktype)
    for timestamp, frame in source.packets:
        output.add(timestamp, wrap(frame))
    path = tmp_path / f"{name}.pcap"
    output.write(path)
    return path


@pytest.mark.parametrize("name", sorted(CASES))
def test_every_platform_capture_format_analyses(tmp_path, name):
    packets, metadata = read_tcp_packets(_rewrap(tmp_path, name))
    assert metadata.link_type == CASES[name][2]
    assert metadata.tcp_packet_count == 10
    assert metadata.decode_errors == 0
    assert metadata.non_ip_packets == 0

    sessions, _ = reassemble(packets)
    assert len(sessions) == 1
    result = identify_and_analyze(sessions[0])
    assert result.protocol == "smtp"
    assert result.starttls_offered is True
    assert result.starttls_state == "offered_not_used"


def test_pktap_carries_the_inner_link_type(tmp_path):
    """PKTAP wraps another DLT; the inner one decides how the frame is read."""
    source = _conversation()
    output = PcapBuilder(linktype=258)
    for timestamp, frame in source.packets:
        # Inner DLT 0 (NULL/loopback) rather than the usual Ethernet.
        output.add(timestamp, wrap_pktap(_null_loopback(frame), inner_dlt=0, ifname=b"lo0"))
    path = tmp_path / "pktap_loopback.pcap"
    output.write(path)

    packets, metadata = read_tcp_packets(path)
    assert metadata.link_type == "PKTAP"
    assert metadata.tcp_packet_count == 10


def test_unsupported_link_type_is_refused_with_a_clear_message(tmp_path):
    builder = PcapBuilder(linktype=105)  # IEEE802_11 — genuinely out of scope
    builder.add(1767225600.0, bytes(64))
    path = tmp_path / "wifi.pcap"
    builder.write(path)
    with pytest.raises(UnsupportedCaptureError) as exc:
        read_tcp_packets(path)
    assert "unsupported link-layer type" in exc.value.message.lower()
    assert "105" in (exc.value.detail or "")


def test_malformed_pktap_header_is_skipped_not_crashed(tmp_path):
    builder = PcapBuilder(linktype=258)
    builder.add(1767225600.0, b"\xff\xff\xff\xff" + bytes(64))  # absurd header length
    builder.add(1767225600.1, bytes(6))  # shorter than the minimum header
    path = tmp_path / "bad_pktap.pcap"
    builder.write(path)
    packets, metadata = read_tcp_packets(path)
    assert packets == []
    assert metadata.packet_count == 2
    assert metadata.non_ip_packets == 2

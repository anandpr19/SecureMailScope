"""TCP stream reconstruction under adverse conditions."""

from __future__ import annotations

import pytest
from pcap_builder import PcapBuilder, TCPFlow

from app.analysis.pcap_reader import read_tcp_packets
from app.analysis.tcp_reassembly import DirectionStream, TCPReassembler, reassemble


def _build(path, configure):
    builder = PcapBuilder()
    flow = TCPFlow(
        builder,
        client=("192.0.2.10", 40001),
        server=("198.51.100.5", 25),
        start_time=1767225600.0,
    )
    flow.handshake()
    configure(flow)
    flow.teardown()
    builder.write(path)
    packets, _ = read_tcp_packets(path)
    sessions, _ = reassemble(packets)
    return sessions[0]


def test_in_order_stream_reassembles_exactly(tmp_path):
    payload = b"".join(f"250-CAP{i}\r\n".encode() for i in range(6))
    session = _build(tmp_path / "a.pcap", lambda f: f.send("s2c", payload))
    assert session.server_to_client.data == payload
    assert session.server_to_client.has_gaps is False


def test_out_of_order_segments_are_reordered(tmp_path):
    chunks = [b"AAAA", b"BBBB", b"CCCC", b"DDDD"]
    session = _build(
        tmp_path / "b.pcap",
        lambda f: f.send_segments_out_of_order("s2c", chunks, [3, 1, 0, 2]),
    )
    stream = session.server_to_client
    assert stream.data == b"AAAABBBBCCCCDDDD"
    assert stream.out_of_order == 3
    assert stream.has_gaps is False


def test_exact_duplicate_is_counted_not_duplicated_in_stream(tmp_path):
    def configure(flow):
        payload = b"EHLO client.example.test\r\n"
        flow.send("c2s", payload)
        flow.retransmit_last("c2s", payload)

    session = _build(tmp_path / "c.pcap", configure)
    stream = session.client_to_server
    assert stream.data == b"EHLO client.example.test\r\n"
    assert stream.duplicates == 1
    assert stream.retransmissions == 1


def test_overlapping_retransmission_keeps_first_observation(tmp_path):
    def configure(flow):
        flow.send("s2c", b"220 first\r\n")
        flow.retransmit_last("s2c", b"220 XXXXX\r\n")

    session = _build(tmp_path / "d.pcap", configure)
    assert session.server_to_client.data == b"220 first\r\n"
    assert session.server_to_client.retransmissions == 1


def test_gap_is_recorded_and_stream_is_not_spliced(tmp_path):
    def configure(flow):
        flow.send("s2c", b"HEAD")
        flow.send_with_gap("s2c", b"TAIL", missing=32)

    session = _build(tmp_path / "e.pcap", configure)
    stream = session.server_to_client
    assert stream.has_gaps is True
    assert stream.missing_bytes == 32
    assert len(stream.runs) == 2
    assert stream.runs[0].data == b"HEAD"
    assert stream.runs[1].data == b"TAIL"


def test_packet_provenance_is_preserved(tmp_path):
    chunks = [b"line-one\r\n", b"line-two\r\n", b"line-three\r\n"]
    session = _build(
        tmp_path / "f.pcap", lambda f: f.send_segments_out_of_order("s2c", chunks, [1, 2, 0])
    )
    run = session.server_to_client.runs[0]
    assert len(run.spans) == 3
    first = run.locate(0)
    second = run.locate(len(chunks[0]))
    assert first.packet_index != second.packet_index
    assert first.packet_index > second.packet_index


def test_fin_and_rst_termination_are_distinguished(tmp_path, fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "smtp_starttls_success.pcap")
    assert reassemble(packets)[0][0].termination == "fin"
    packets, _ = read_tcp_packets(fixture_dir / "smtp_handshake_failure.pcap")
    assert reassemble(packets)[0][0].termination == "rst"


def test_mid_stream_capture_is_flagged_as_incomplete_handshake(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "mid_stream_capture.pcap")
    session = reassemble(packets)[0][0]
    assert session.complete_handshake is False
    assert session.client_to_server.isn_from_syn is False


def test_client_server_orientation_from_syn(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "smtp_starttls_success.pcap")
    session = reassemble(packets)[0][0]
    assert session.server_port == 587
    assert session.client_port >= 1024


def test_sequence_number_wraparound(tmp_path):
    stream = DirectionStream()
    stream.isn = 0xFFFFFF00

    class _Packet:
        def __init__(self, seq, payload, index):
            self.seq = seq
            self.payload = payload
            self.index = index
            self.timestamp = float(index)
            self.syn = self.fin = self.rst = self.ack_flag = False

    stream.add(_Packet(0xFFFFFF00, b"A" * 128, 1))
    stream.add(_Packet(0xFFFFFF80, b"B" * 128, 2))
    stream.finalize()
    assert stream.data == b"A" * 128 + b"B" * 128
    assert stream.has_gaps is False


def test_session_limit_drops_extra_flows(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "mixed_soc_capture.pcap")
    sessions, dropped = reassemble(packets, max_sessions=3)
    assert len(sessions) == 3
    assert dropped > 0


def test_edge_case_fixture_exercises_every_condition(fixture_dir):
    packets, _ = read_tcp_packets(fixture_dir / "tcp_edge_cases.pcap")
    session = reassemble(packets)[0][0]
    c2s, s2c = session.client_to_server, session.server_to_client
    assert c2s.duplicates >= 1
    assert s2c.duplicates >= 1
    assert c2s.out_of_order >= 1
    assert s2c.out_of_order >= 2
    assert c2s.retransmissions + s2c.retransmissions >= 3
    assert s2c.has_gaps is True
    assert s2c.missing_bytes == 64
    assert s2c.runs[0].data.startswith(b"220 mail.example.test ESMTP")


@pytest.mark.parametrize("max_bytes", [64, 128])
def test_per_direction_byte_limit_marks_truncation(fixture_dir, max_bytes):
    packets, _ = read_tcp_packets(fixture_dir / "smtp_starttls_success.pcap")
    reassembler = TCPReassembler(max_bytes_per_direction=max_bytes)
    for packet in packets:
        reassembler.add(packet)
    session = reassembler.sessions()[0]
    assert session.truncated_by_limit is True

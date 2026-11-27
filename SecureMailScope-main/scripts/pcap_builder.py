"""Deterministic PCAP construction for synthetic fixtures.

Gives explicit control over sequence numbers and emission order so
retransmissions, duplicates, out-of-order delivery and stream gaps can be
produced exactly. Test data only.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path

import dpkt

TH_FIN, TH_SYN, TH_RST, TH_PUSH, TH_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class PcapBuilder:
    linktype: int = dpkt.pcap.DLT_EN10MB
    packets: list[tuple[float, bytes]] = field(default_factory=list)

    def add(self, timestamp: float, raw: bytes) -> None:
        self.packets.append((timestamp, raw))

    def write(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as handle:
            writer = dpkt.pcap.Writer(handle, linktype=self.linktype)
            for timestamp, raw in self.packets:
                writer.writepkt(raw, ts=timestamp)
        return path

    def raw_bytes(self) -> bytes:
        import io

        buffer = io.BytesIO()
        writer = dpkt.pcap.Writer(buffer, linktype=self.linktype)
        for timestamp, raw in self.packets:
            writer.writepkt(raw, ts=timestamp)
        return buffer.getvalue()


def _mac(index: int) -> bytes:
    return bytes([0x02, 0x00, 0x00, 0x00, 0x00, index & 0xFF])


def wrap_pktap(frame: bytes, *, inner_dlt: int = dpkt.pcap.DLT_EN10MB,
               ifname: bytes = b"en0") -> bytes:
    """Wrap an Ethernet frame in an Apple PKTAP header (macOS `tcpdump -i any`)."""
    header_length = 108
    header = bytearray(header_length)
    struct.pack_into("<I", header, 0, header_length)   # pth_length
    struct.pack_into("<I", header, 4, 1)               # pth_type_next
    struct.pack_into("<I", header, 8, inner_dlt)       # pth_dlt
    header[12 : 12 + len(ifname)] = ifname             # pth_ifname
    return bytes(header) + frame


def wrap_sll(packet: bytes, *, ethertype: int = dpkt.ethernet.ETH_TYPE_IP) -> bytes:
    """Wrap an IP packet in a Linux cooked-capture v1 header (`tcpdump -i any`)."""
    return bytes(dpkt.sll.SLL(type=0, hrd=1, hlen=6, hdr=bytes(8), ethtype=ethertype)) + packet


def wrap_sll2(packet: bytes, *, ethertype: int = dpkt.ethernet.ETH_TYPE_IP) -> bytes:
    """Wrap an IP packet in a Linux cooked-capture v2 header (libpcap >= 1.10)."""
    return (
        bytes(dpkt.sll2.SLL2(ethtype=ethertype, mbz=0, intindex=1, hrd=1, type=0,
                             hlen=6, hdr=bytes(8)))
        + packet
    )


class TCPFlow:
    """A single synthetic TCP conversation written into a :class:`PcapBuilder`."""

    def __init__(
        self,
        builder: PcapBuilder,
        *,
        client: tuple[str, int],
        server: tuple[str, int],
        start_time: float,
        client_isn: int = 1000,
        server_isn: int = 5000,
        ipv6: bool = False,
        step: float = 0.01,
        flow_index: int = 0,
    ) -> None:
        self.builder = builder
        self.client_ip, self.client_port = client
        self.server_ip, self.server_port = server
        self.ipv6 = ipv6
        self.time = start_time
        self.step = step
        self.client_seq = client_isn
        self.server_seq = server_isn
        self.client_mac = _mac(2 * flow_index + 1)
        self.server_mac = _mac(2 * flow_index + 2)

    def _emit(self, direction: str, seq: int, ack: int, flags: int, payload: bytes) -> None:
        if direction == "c2s":
            src_ip, dst_ip = self.client_ip, self.server_ip
            src_port, dst_port = self.client_port, self.server_port
            src_mac, dst_mac = self.client_mac, self.server_mac
        else:
            src_ip, dst_ip = self.server_ip, self.client_ip
            src_port, dst_port = self.server_port, self.client_port
            src_mac, dst_mac = self.server_mac, self.client_mac

        tcp = dpkt.tcp.TCP(
            sport=src_port,
            dport=dst_port,
            seq=seq & 0xFFFFFFFF,
            ack=ack & 0xFFFFFFFF,
            off=5,
            flags=flags,
            win=65535,
            data=payload,
        )
        if self.ipv6:
            network = dpkt.ip6.IP6(
                src=socket.inet_pton(socket.AF_INET6, src_ip),
                dst=socket.inet_pton(socket.AF_INET6, dst_ip),
                nxt=dpkt.ip.IP_PROTO_TCP,
                hlim=64,
                plen=len(bytes(tcp)),
                data=tcp,
            )
            ethertype = dpkt.ethernet.ETH_TYPE_IP6
        else:
            network = dpkt.ip.IP(
                src=socket.inet_aton(src_ip),
                dst=socket.inet_aton(dst_ip),
                p=dpkt.ip.IP_PROTO_TCP,
                ttl=64,
                data=tcp,
            )
            network.len = 20 + len(bytes(tcp))
            ethertype = dpkt.ethernet.ETH_TYPE_IP

        frame = dpkt.ethernet.Ethernet(
            src=src_mac, dst=dst_mac, type=ethertype, data=network
        )
        self.builder.add(round(self.time, 6), bytes(frame))
        self.time += self.step

    def handshake(self) -> None:
        self._emit("c2s", self.client_seq, 0, TH_SYN, b"")
        self.client_seq += 1
        self._emit("s2c", self.server_seq, self.client_seq, TH_SYN | TH_ACK, b"")
        self.server_seq += 1
        self._emit("c2s", self.client_seq, self.server_seq, TH_ACK, b"")

    def send(self, direction: str, payload: bytes) -> None:
        """Send ``payload`` in order and advance the sequence number."""
        if not payload:
            return
        if direction == "c2s":
            self._emit("c2s", self.client_seq, self.server_seq, TH_PUSH | TH_ACK, payload)
            self.client_seq += len(payload)
        else:
            self._emit("s2c", self.server_seq, self.client_seq, TH_PUSH | TH_ACK, payload)
            self.server_seq += len(payload)

    def send_segments_out_of_order(
        self, direction: str, chunks: list[bytes], order: list[int]
    ) -> None:
        """Emit ``chunks`` on the wire in ``order`` while keeping seq correct."""
        base = self.client_seq if direction == "c2s" else self.server_seq
        offsets = []
        cursor = base
        for chunk in chunks:
            offsets.append(cursor)
            cursor += len(chunk)
        for position in order:
            seq = offsets[position]
            ack = self.server_seq if direction == "c2s" else self.client_seq
            self._emit(direction, seq, ack, TH_PUSH | TH_ACK, chunks[position])
        if direction == "c2s":
            self.client_seq = cursor
        else:
            self.server_seq = cursor

    def retransmit_last(self, direction: str, payload: bytes) -> None:
        """Re-emit the previous ``payload`` at its original sequence number."""
        if direction == "c2s":
            seq = self.client_seq - len(payload)
            self._emit("c2s", seq, self.server_seq, TH_PUSH | TH_ACK, payload)
        else:
            seq = self.server_seq - len(payload)
            self._emit("s2c", seq, self.client_seq, TH_PUSH | TH_ACK, payload)

    def send_with_gap(self, direction: str, payload: bytes, missing: int) -> None:
        """Advance the sequence number past ``missing`` never-captured bytes."""
        if direction == "c2s":
            self.client_seq += missing
        else:
            self.server_seq += missing
        self.send(direction, payload)

    def teardown(self, *, reset: bool = False) -> None:
        if reset:
            self._emit("s2c", self.server_seq, self.client_seq, TH_RST | TH_ACK, b"")
            return
        self._emit("c2s", self.client_seq, self.server_seq, TH_FIN | TH_ACK, b"")
        self.client_seq += 1
        self._emit("s2c", self.server_seq, self.client_seq, TH_FIN | TH_ACK, b"")
        self.server_seq += 1
        self._emit("c2s", self.client_seq, self.server_seq, TH_ACK, b"")

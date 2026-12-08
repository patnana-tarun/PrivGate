#!/usr/bin/env python3
"""
pcaplib.py
------------------------------------------------------------------------------
Small, dependency-free pcap helpers shared by the PrivGate laptop tools
(gen_canary_pcaps.py, check_leaks.py, vehicle_sim.py tests).

  * read classic pcap files: both byte orders, microsecond and nanosecond
    magic, link types Ethernet (1), raw IPv4 (101/228), Linux cooked SLL
    (113) and SLL2 (276); a truncated last record (e.g. a `.pcap.part` file
    of a gateway that was killed) is tolerated and reported
  * write classic pcap files (little-endian, microseconds, Ethernet)
  * build Ethernet / IPv4 / TCP / UDP frames with correct checksums
  * decode frames back to (flow, seq, flags, payload)
  * rebuild TCP byte streams per flow and direction, ordered by sequence
    number (retransmissions / overlaps: the first copy of a byte wins;
    holes are remembered so callers can tell "missing" from "masked")

Python 3 standard library only.

    from pcaplib import read_pcap, write_pcap, tcp_frame, rebuild_streams
    recs = read_pcap("x.pcap")                 # PcapFile: .records, .truncated
    streams, udp = rebuild_streams(recs.records)
------------------------------------------------------------------------------
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_IPV4 = 228
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


# ------------------------------------------------------------------ reading --
@dataclass
class Record:
    ts: float                # seconds since the epoch
    data: bytes              # captured bytes (link layer as in the file)
    orig_len: int
    linktype: int = LINKTYPE_ETHERNET


@dataclass
class PcapFile:
    path: str
    linktype: int
    nanosecond: bool
    big_endian: bool
    records: List[Record]
    truncated: bool = False  # last record was cut short (crash / .part)
    error: str = ""          # not a pcap / unreadable header


def parse_pcap_bytes(blob: bytes, path: str = "<bytes>") -> PcapFile:
    """Parse a classic pcap held in memory. Never raises on bad content."""
    if len(blob) < 24:
        return PcapFile(path, 0, False, False, [], truncated=bool(blob),
                        error="shorter than a pcap global header")
    magic_le = struct.unpack("<I", blob[:4])[0]
    table = {0xA1B2C3D4: ("<", False), 0xA1B23C4D: ("<", True),
             0xD4C3B2A1: (">", False), 0x4D3CB2A1: (">", True)}
    if magic_le not in table:
        return PcapFile(path, 0, False, False, [], error="not a classic pcap "
                        "(pcapng is not supported: save as pcap in Wireshark)")
    order, nano = table[magic_le]
    linktype = struct.unpack(order + "I", blob[20:24])[0] & 0x0FFFFFFF
    div = 1e9 if nano else 1e6
    recs: List[Record] = []
    pos, n = 24, len(blob)
    truncated = False
    hdr = struct.Struct(order + "IIII")
    while pos < n:
        if pos + 16 > n:
            truncated = True
            break
        sec, frac, incl, orig = hdr.unpack_from(blob, pos)
        pos += 16
        if incl > 0x4000000:          # absurd length: corrupt tail
            truncated = True
            break
        if pos + incl > n:
            truncated = True
            break
        recs.append(Record(sec + frac / div, blob[pos:pos + incl], orig, linktype))
        pos += incl
    return PcapFile(path, linktype, nano, order == ">", recs, truncated)


def read_pcap(path: str) -> PcapFile:
    with open(path, "rb") as handle:
        return parse_pcap_bytes(handle.read(), path)


# ------------------------------------------------------------------ writing --
def pcap_global_header(linktype: int = LINKTYPE_ETHERNET, snaplen: int = 65535) -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)


def pcap_record(frame: bytes, ts: float) -> bytes:
    sec = int(ts)
    usec = int(round((ts - sec) * 1e6))
    if usec >= 1000000:
        sec, usec = sec + 1, usec - 1000000
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


def write_pcap(path: str, frames: Iterable, start_ts: Optional[float] = None,
               step: float = 0.001, linktype: int = LINKTYPE_ETHERNET) -> int:
    """Write frames (bytes, or (ts, bytes) tuples). Returns the frame count."""
    ts = time.time() if start_ts is None else start_ts
    count = 0
    with open(path, "wb") as out:
        out.write(pcap_global_header(linktype))
        for item in frames:
            if isinstance(item, tuple):
                ts_i, frame = item
            else:
                ts_i, frame = ts + count * step, item
            out.write(pcap_record(frame, ts_i))
            count += 1
    return count


# ----------------------------------------------------------------- building --
def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip_bytes(addr) -> bytes:
    if isinstance(addr, (bytes, bytearray)):
        return bytes(addr)
    return bytes(int(p) for p in str(addr).split("."))


def ip_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def mac_bytes(mac) -> bytes:
    if isinstance(mac, (bytes, bytearray)):
        return bytes(mac)
    return bytes.fromhex(str(mac).replace(":", ""))


def ipv4_header(src: bytes, dst: bytes, protocol: int, payload_len: int,
                ident: int, ttl: int = 64) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, ident & 0xFFFF,
                         0x4000, ttl, protocol, 0, src, dst)
    return header[:10] + struct.pack("!H", internet_checksum(header)) + header[12:]


def l4_checksum(src: bytes, dst: bytes, protocol: int, segment: bytes) -> int:
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, protocol, len(segment))
    return internet_checksum(pseudo + segment)


def ether(src_mac, dst_mac, ethertype: int = 0x0800) -> bytes:
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ethertype)


def tcp_frame(src_ip, dst_ip, sport: int, dport: int, seq: int, ack: int,
              flags: int, payload: bytes = b"", ident: int = 1,
              src_mac="02:00:00:00:00:02", dst_mac="02:00:00:00:00:01",
              window: int = 64240) -> bytes:
    """Ethernet + IPv4 + TCP (no options) frame with valid checksums."""
    s, d = ip_bytes(src_ip), ip_bytes(dst_ip)
    header = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF,
                         ack & 0xFFFFFFFF, 5 << 4, flags, window, 0, 0)
    csum = l4_checksum(s, d, 6, header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    ip = ipv4_header(s, d, 6, len(header) + len(payload), ident)
    return ether(src_mac, dst_mac) + ip + header + payload


def udp_frame(src_ip, dst_ip, sport: int, dport: int, payload: bytes,
              ident: int = 1, src_mac="02:00:00:00:00:02",
              dst_mac="02:00:00:00:00:01") -> bytes:
    s, d = ip_bytes(src_ip), ip_bytes(dst_ip)
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    csum = l4_checksum(s, d, 17, header + payload) or 0xFFFF
    header = header[:6] + struct.pack("!H", csum)
    ip = ipv4_header(s, d, 17, len(header) + len(payload), ident)
    return ether(src_mac, dst_mac) + ip + header + payload


class TcpConversation:
    """Builds the frames of one client->server TCP connection.

    conv = TcpConversation("10.0.0.2", 40001, "10.0.0.1", 8080, isn=1000)
    frames = conv.handshake() + conv.send(b"GET / ...") + conv.close()
    conv.next_seq is the sequence number of the next client byte.
    """

    def __init__(self, cip, cport: int, sip, sport: int, isn: int = 1000,
                 server_isn: int = 500000, ident: int = 1,
                 cmac="02:00:00:00:00:02", smac="02:00:00:00:00:01"):
        self.cip, self.cport, self.sip, self.sport = cip, cport, sip, sport
        self.cmac, self.smac = cmac, smac
        self.isn, self.server_isn = isn & 0xFFFFFFFF, server_isn & 0xFFFFFFFF
        self.next_seq = (self.isn + 1) & 0xFFFFFFFF
        self.server_seq = (self.server_isn + 1) & 0xFFFFFFFF
        self.ident = ident

    def _id(self) -> int:
        self.ident = (self.ident + 1) & 0xFFFF
        return self.ident

    def _c(self, seq, ack, flags, payload=b""):
        return tcp_frame(self.cip, self.sip, self.cport, self.sport, seq, ack,
                         flags, payload, self._id(), self.cmac, self.smac)

    def _s(self, seq, ack, flags, payload=b""):
        return tcp_frame(self.sip, self.cip, self.sport, self.cport, seq, ack,
                         flags, payload, self._id(), self.smac, self.cmac)

    def handshake(self) -> List[bytes]:
        return [self._c(self.isn, 0, TCP_SYN),
                self._s(self.server_isn, self.next_seq, TCP_SYN | TCP_ACK),
                self._c(self.next_seq, self.server_seq, TCP_ACK)]

    def send(self, payload: bytes) -> List[bytes]:
        """One client data segment (PSH|ACK); advances next_seq."""
        frame = self._c(self.next_seq, self.server_seq, TCP_PSH | TCP_ACK, payload)
        self.next_seq = (self.next_seq + len(payload)) & 0xFFFFFFFF
        return [frame]

    def server_ack(self) -> List[bytes]:
        return [self._s(self.server_seq, self.next_seq, TCP_ACK)]

    def server_send(self, payload: bytes) -> List[bytes]:
        frame = self._s(self.server_seq, self.next_seq, TCP_PSH | TCP_ACK, payload)
        self.server_seq = (self.server_seq + len(payload)) & 0xFFFFFFFF
        return [frame]

    def close(self) -> List[bytes]:
        out = [self._c(self.next_seq, self.server_seq, TCP_FIN | TCP_ACK),
               self._s(self.server_seq, self.next_seq + 1, TCP_FIN | TCP_ACK),
               self._c(self.next_seq + 1, self.server_seq + 1, TCP_ACK)]
        self.next_seq = (self.next_seq + 1) & 0xFFFFFFFF
        return out


# ----------------------------------------------------------------- decoding --
@dataclass
class Packet:
    ts: float
    proto: int               # 6 TCP, 17 UDP
    src: str
    sport: int
    dst: str
    dport: int
    seq: int = 0
    flags: int = 0
    payload: bytes = b""

    @property
    def flow(self) -> str:
        return f"{self.src}:{self.sport}>{self.dst}:{self.dport}"


def _l3_offset(data: bytes, linktype: int) -> Optional[int]:
    if linktype == LINKTYPE_ETHERNET:
        off, etype = 14, data[12:14] if len(data) >= 14 else b""
        while etype in (b"\x81\x00", b"\x88\xa8") and len(data) >= off + 4:
            etype = data[off + 2:off + 4]
            off += 4
        return off if etype == b"\x08\x00" else None
    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
        return 0
    if linktype == LINKTYPE_LINUX_SLL:
        return 16 if len(data) >= 16 and data[14:16] == b"\x08\x00" else None
    if linktype == LINKTYPE_LINUX_SLL2:
        return 20 if len(data) >= 20 and data[0:2] == b"\x08\x00" else None
    return None


def decode(rec: Record) -> Optional[Packet]:
    """IPv4 TCP/UDP packet of a record, or None (anything else / malformed)."""
    data = rec.data
    off = _l3_offset(data, rec.linktype)
    if off is None or len(data) < off + 20 or data[off] >> 4 != 4:
        return None
    ihl = (data[off] & 0x0F) * 4
    total = struct.unpack_from("!H", data, off + 2)[0]
    proto = data[off + 9]
    frag = struct.unpack_from("!H", data, off + 6)[0]
    if ihl < 20 or frag & 0x1FFF:
        return None
    end = min(len(data), off + total) if total >= ihl else len(data)
    src, dst = ip_str(data[off + 12:off + 16]), ip_str(data[off + 16:off + 20])
    l4 = off + ihl
    if proto == 6 and end >= l4 + 20:
        sport, dport, seq = struct.unpack_from("!HHI", data, l4)
        doff = (data[l4 + 12] >> 4) * 4
        flags = data[l4 + 13]
        if doff < 20 or l4 + doff > end:
            return None
        return Packet(rec.ts, 6, src, sport, dst, dport, seq, flags,
                      data[l4 + doff:end])
    if proto == 17 and end >= l4 + 8:
        sport, dport = struct.unpack_from("!HH", data, l4)
        return Packet(rec.ts, 17, src, sport, dst, dport, payload=data[l4 + 8:end])
    return None


# ------------------------------------------------------------- reassembly ---
@dataclass
class TcpStream:
    """One direction of one TCP connection, rebuilt by sequence number."""
    flow: str
    base_seq: int                     # absolute seq of data[0]
    syn_seen: bool
    data: bytearray = field(default_factory=bytearray)
    holes: List[Tuple[int, int]] = field(default_factory=list)  # [start, end)
    segments: int = 0
    overlaps: int = 0

    def offset_of(self, seq: int) -> int:
        """Offset in data of absolute sequence number seq (may be < 0)."""
        rel = (seq - self.base_seq) & 0xFFFFFFFF
        return rel - (1 << 32) if rel >= (1 << 31) else rel

    def window(self, start: int, length: int) -> Optional[bytes]:
        """data[start:start+length] if fully captured (no hole), else None."""
        if start < 0 or start + length > len(self.data):
            return None
        for h0, h1 in self.holes:
            if h0 < start + length and start < h1:
                return None
        return bytes(self.data[start:start + length])


def _finish_stream(flow: str, isn: Optional[int], segs: List[Tuple[int, bytes]]) -> TcpStream:
    if isn is not None:
        base = (isn + 1) & 0xFFFFFFFF
    else:
        base = segs[0][0]
        for seq, _ in segs:                 # lowest seq, wrap-aware
            if ((seq - base) & 0xFFFFFFFF) >= (1 << 31):
                base = seq
    stream = TcpStream(flow, base, isn is not None)
    placed: List[Tuple[int, int]] = []
    rel_segs = []
    for seq, payload in segs:
        rel = (seq - base) & 0xFFFFFFFF
        if rel >= (1 << 31):                # before the base: clip
            cut = (1 << 32) - rel
            if cut >= len(payload):
                continue
            payload, rel = payload[cut:], 0
        rel_segs.append((rel, payload))
    rel_segs.sort(key=lambda item: item[0])
    data = bytearray()
    covered_end = 0
    for rel, payload in rel_segs:
        end = rel + len(payload)
        if end > (1 << 28):                 # nonsense (> 256 MB jump): skip
            continue
        if rel > covered_end:
            stream.holes.append((covered_end, rel))
        if len(data) < end:
            data.extend(b"\x00" * (end - len(data)))
        if rel < covered_end:               # overlap / retransmission
            stream.overlaps += 1
            if end > covered_end:
                data[covered_end:end] = payload[covered_end - rel:]
        else:
            data[rel:end] = payload
        covered_end = max(covered_end, end)
        placed.append((rel, end))
        stream.segments += 1
    stream.data = data
    return stream


def rebuild_streams(records: Iterable[Record]) -> Tuple[List[TcpStream], List[Packet]]:
    """Rebuild TCP streams (per flow + direction, split at a new SYN) and
    return them with the list of UDP packets, in capture order."""
    open_: Dict[str, Tuple[Optional[int], List[Tuple[int, bytes]]]] = {}
    done: List[TcpStream] = []
    udp: List[Packet] = []
    for rec in records:
        pkt = decode(rec)
        if pkt is None:
            continue
        if pkt.proto == 17:
            udp.append(pkt)
            continue
        key = pkt.flow
        if pkt.flags & TCP_SYN:
            prev = open_.get(key)
            if prev is not None and prev[0] != pkt.seq:     # a new connection
                if prev[1]:
                    done.append(_finish_stream(key, prev[0], prev[1]))
                prev = None
            if prev is None:
                open_[key] = (pkt.seq, [])
            continue
        if not pkt.payload:
            continue
        if key not in open_:
            open_[key] = (None, [])
        open_[key][1].append((pkt.seq, pkt.payload))
    for key, (isn, segs) in open_.items():
        if segs:
            done.append(_finish_stream(key, isn, segs))
    return done, udp

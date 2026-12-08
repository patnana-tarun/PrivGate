#!/usr/bin/env python3
"""
gen_sample_pcap.py
------------------------------------------------------------------------------
Generates a small, valid Ethernet/IPv4/TCP+UDP capture (classic pcap) that
contains fake sensitive data: HTTP login form, Basic auth, cookies, an email
address and a test credit-card number. Open it in Wireshark to inspect.

Use it to develop the project before you have a real Wireshark capture.
No third-party packages required.

    python3 gen_sample_pcap.py sample.pcap
    python3 gen_sample_pcap.py swapped.pcap --big-endian   # byte-order test
------------------------------------------------------------------------------
"""
import struct
import sys
import time

CLIENT_MAC = bytes.fromhex("02aabbccdd01")
SERVER_MAC = bytes.fromhex("02aabbccdd02")
CLIENT_IP = bytes([192, 168, 56, 10])
SERVER_IP = bytes([192, 168, 56, 20])


def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header(src, dst, protocol, payload_len, ident):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + payload_len, ident,
                         0x4000, 64, protocol, 0, src, dst)
    checksum = internet_checksum(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:]


def l4_checksum(src, dst, protocol, segment):
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, protocol, len(segment))
    return internet_checksum(pseudo + segment)


def tcp_frame(src_ip, dst_ip, src_mac, dst_mac, sport, dport, seq, payload, ident):
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 0x18,
                         64240, 0, 0)
    checksum = l4_checksum(src_ip, dst_ip, 6, header + payload)
    header = header[:16] + struct.pack("!H", checksum) + header[18:]
    ip = ipv4_header(src_ip, dst_ip, 6, len(header) + len(payload), ident)
    return dst_mac + src_mac + b"\x08\x00" + ip + header + payload


def udp_frame(src_ip, dst_ip, src_mac, dst_mac, sport, dport, payload, ident):
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    checksum = l4_checksum(src_ip, dst_ip, 17, header + payload) or 0xFFFF
    header = header[:6] + struct.pack("!H", checksum)
    ip = ipv4_header(src_ip, dst_ip, 17, len(header) + len(payload), ident)
    return dst_mac + src_mac + b"\x08\x00" + ip + header + payload


def arp_frame():
    """42-byte ARP request: not IPv4, the server should reject it."""
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, CLIENT_MAC,
                      CLIENT_IP, b"\x00" * 6, SERVER_IP)
    return b"\xff" * 6 + CLIENT_MAC + b"\x08\x06" + arp


def build_frames():
    frames = [arp_frame()]
    ident = 1000

    def http_req(text):
        nonlocal ident
        ident += 1
        return tcp_frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC,
                         51000, 80, ident * 1000, text.encode(), ident)

    def http_resp(body_len, seq_seed):
        nonlocal ident
        ident += 1
        body = (b"<p>QNX sanitizer demo page " * 60)[:body_len]
        text = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                b"Set-Cookie: session_id=9f8e7d6c5b4a\r\n\r\n") + body
        return tcp_frame(SERVER_IP, CLIENT_IP, SERVER_MAC, CLIENT_MAC,
                         80, 51000, seq_seed, text, ident)

    frames.append(http_req(
        "POST /login HTTP/1.1\r\nHost: 192.168.56.20\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        "username=alice&password=Secret123"))
    frames.append(http_resp(1300, 7000))
    frames.append(http_req(
        "GET /account HTTP/1.1\r\nHost: 192.168.56.20\r\n"
        "Authorization: Basic YWxpY2U6U2VjcmV0MTIz\r\n"
        "Cookie: session_id=9f8e7d6c5b4a\r\n\r\n"))
    for chunk in range(6):                       # large frames to fill 64 KB
        frames.append(http_resp(1350, 9000 + chunk * 1400))

    ident += 1
    frames.append(udp_frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC,
                            40000, 514, b"<14>billing: customer bob@example.com "
                            b"paid with card 4111 1111 1111 1111", ident))
    ident += 1
    dns_query = (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) +
                 b"\x03qnx\x03com\x00" + struct.pack("!HH", 1, 1))
    frames.append(udp_frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC,
                            40001, 53, dns_query, ident))
    return frames


def write_pcap(path, frames, big_endian=False):
    order = ">" if big_endian else "<"
    start = int(time.time())
    with open(path, "wb") as out:
        out.write(struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            out.write(struct.pack(order + "IIII", start, index * 1000,
                                  len(frame), len(frame)))
            out.write(frame)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: gen_sample_pcap.py OUTPUT.pcap [--big-endian]")
    all_frames = build_frames()
    write_pcap(sys.argv[1], all_frames, "--big-endian" in sys.argv)
    print(f"wrote {len(all_frames)} frames, "
          f"{sum(len(f) for f in all_frames)} bytes to {sys.argv[1]}")

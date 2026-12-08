#!/usr/bin/env python3
"""
gen_datasets.py
------------------------------------------------------------------------------
Generates the demo datasets in tests/datasets/. Every capture is a classic
pcap (Ethernet link type) with FAKE data only, so it is safe to show.

    python3 tests/gen_datasets.py            # writes tests/datasets/*.pcap

  secrets.pcap    every kind of secret the sanitizer masks, plus clean
                  packets that must stay unchanged
  malformed.pcap  one bad frame for every reject reason (L2, L3, L4),
                  each followed by a good frame
  bulk.pcap       1,500 frames of mixed traffic (> 64 KB without repeats)
                  with a few secrets hidden inside

See tests/datasets/README.md for what each one demonstrates. Reuses the frame builders
from gen_sample_pcap.py.
------------------------------------------------------------------------------
"""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_sample_pcap import (CLIENT_IP, CLIENT_MAC, SERVER_IP, SERVER_MAC,  # noqa: E402
                             arp_frame, internet_checksum, tcp_frame,
                             udp_frame, write_pcap)

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datasets")
DNS_IP = bytes([192, 168, 56, 1])


class Ident:
    """IPv4 identification counter shared by all frames of one capture."""
    def __init__(self, start):
        self.value = start

    def next(self):
        self.value += 1
        return self.value


def http_from_client(ident, text, sport=51000, dport=80):
    return tcp_frame(CLIENT_IP, SERVER_IP, CLIENT_MAC, SERVER_MAC, sport, dport,
                     ident.value * 1000, text.encode(), ident.next())


def http_from_server(ident, text, sport=80, dport=51000):
    return tcp_frame(SERVER_IP, CLIENT_IP, SERVER_MAC, CLIENT_MAC, sport, dport,
                     ident.value * 1000, text.encode(), ident.next())


def udp_from_client(ident, dport, payload, dst_ip=SERVER_IP, sport=40000):
    return udp_frame(CLIENT_IP, dst_ip, CLIENT_MAC, SERVER_MAC, sport, dport,
                     payload, ident.next())


def dns_query(ident, name, query_id):
    question = b"".join(bytes([len(part)]) + part.encode()
                        for part in name.split(".")) + b"\x00"
    payload = (struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0) +
               question + struct.pack("!HH", 1, 1))
    return udp_from_client(ident, 53, payload, dst_ip=DNS_IP,
                           sport=50000 + query_id % 1000)


def raw_ipv4_frame(protocol, l4_bytes, ident, *, version_ihl=0x45,
                   total_len=None, flags_frag=0x4000, fix_checksum=True,
                   ether_type=b"\x08\x00"):
    """IPv4 frame with every header field under our control."""
    if total_len is None:
        total_len = 20 + len(l4_bytes)
    header = struct.pack("!BBHHHBBH4s4s", version_ihl, 0, total_len, ident,
                         flags_frag, 64, protocol, 0, CLIENT_IP, SERVER_IP)
    if fix_checksum:
        header = header[:10] + struct.pack("!H", internet_checksum(header)) + header[12:]
    return SERVER_MAC + CLIENT_MAC + ether_type + header + l4_bytes


# ------------------------------------------------------------- secrets.pcap --
def build_secrets():
    ident = Ident(2000)
    frames = [
        # 1  clean: DNS lookup, nothing to mask
        dns_query(ident, "portal.example.com", 0x1111),
        # 2  HTML form login: password= (and the username stays visible)
        http_from_client(ident,
            "POST /login HTTP/1.1\r\nHost: portal.example.com\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            "username=alice&password=Secret123&remember=1"),
        # 3  server answer: Set-Cookie header
        http_from_server(ident,
            "HTTP/1.1 302 Found\r\nLocation: /home\r\n"
            "Set-Cookie: session_id=9f8e7d6c5b4a3210; HttpOnly\r\n\r\n"),
        # 4  password in the URL query string: pwd=
        http_from_client(ident,
            "GET /api/sync?user=bob&pwd=hunter2&format=json HTTP/1.1\r\n"
            "Host: portal.example.com\r\n\r\n"),
        # 5  Basic auth + Cookie header in one request (2 fields)
        http_from_client(ident,
            "GET /account HTTP/1.1\r\nHost: portal.example.com\r\n"
            "Authorization: Basic YWxpY2U6U2VjcmV0MTIz\r\n"
            "Cookie: session_id=9f8e7d6c5b4a3210; theme=dark\r\n\r\n"),
        # 6  Bearer token (Authorization header)
        http_from_client(ident,
            "GET /api/orders HTTP/1.1\r\nHost: api.example.com\r\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.ZmFrZS10b2tlbg.c2lnbmF0dXJl\r\n"
            "Accept: application/json\r\n\r\n"),
        # 7  change-password form: passwd= and pass= (2 fields)
        http_from_client(ident,
            "POST /settings/password HTTP/1.1\r\nHost: portal.example.com\r\n\r\n"
            "old_passwd=Winter2025&pass=Summer2026"),
        # 8  clean: plain web page, nothing to mask
        http_from_server(ident,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            "<html><body><h1>Welcome back</h1><p>Your dashboard is ready.</p>"
            "</body></html>"),
        # 9  syslog over UDP: e-mail + card number with spaces (2 fields)
        udp_from_client(ident, 514,
            b"<14>billing: customer carol.smith@example.com paid with card "
            b"4111 1111 1111 1111 amount=49.90"),
        # 10 order confirmation: card with dashes, 15-digit Amex, two e-mails
        http_from_server(ident,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
            "Order 7781 confirmed for dave@example.org (copy to sales@example.com).\n"
            "Visa 5500-0000-0000-0004, backup Amex 378282246310005.\n"),
        # 11 clean: NTP-style UDP with only numbers that are NOT card-like
        udp_from_client(ident, 123,
            b"time sync id=20261016 offset=0.0042 delay=0.0130 stratum=2"),
        # 12 mixed JSON-ish body: email + form password inside
        http_from_client(ident,
            "POST /signup HTTP/1.1\r\nHost: portal.example.com\r\n\r\n"
            "email=erin%2Bqnx@example.net&name=Erin&password=Pa55word!"),
    ]
    return frames


# ----------------------------------------------------------- malformed.pcap --
def build_malformed():
    ident = Ident(3000)
    good_udp = lambda: udp_from_client(ident, 9999, b"good frame, all 3 layers OK")

    ipv6_frame = (SERVER_MAC + CLIENT_MAC + b"\x86\xdd" +
                  struct.pack("!IHBB", 0x60000000, 8, 17, 64) +
                  bytes(15) + b"\x01" + bytes(15) + b"\x02" +
                  struct.pack("!HHHH", 40000, 9999, 8, 0))
    vlan_frame = (SERVER_MAC + CLIENT_MAC + b"\x81\x00\x00\x0a" +
                  udp_from_client(ident, 9999, b"vlan tagged")[12:])
    bad_checksum = bytearray(udp_from_client(ident, 9999, b"checksum broken"))
    bad_checksum[14 + 10] ^= 0xFF
    icmp_echo = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"ping-data"
    icmp_echo = icmp_echo[:2] + struct.pack("!H", internet_checksum(icmp_echo)) + icmp_echo[4:]
    tcp_bad_offset = struct.pack("!HHIIBBHHH", 51000, 80, 1, 1, 3 << 4, 0x18,
                                 64240, 0, 0) + b"data"
    udp_too_long = struct.pack("!HHHH", 40000, 9999, 200, 0) + b"short"

    frames = [
        good_udp(),
        SERVER_MAC + CLIENT_MAC[:6],                     # 2  L2: 12 bytes, too short
        good_udp(),
        arp_frame(),                                     # 4  L2: ARP, not IPv4
        good_udp(),
        ipv6_frame,                                      # 6  L2: IPv6, not IPv4
        good_udp(),
        vlan_frame,                                      # 8  L2: 802.1Q VLAN tag
        good_udp(),
        raw_ipv4_frame(17, struct.pack("!HHHH", 1, 2, 8, 0), ident.next(),
                       version_ihl=0x65),                # 10 L3: version 6 in IPv4
        good_udp(),
        bytes(bad_checksum),                             # 12 L3: bad IP checksum
        good_udp(),
        raw_ipv4_frame(17, struct.pack("!HHHH", 1, 2, 8, 0) + b"x",
                       ident.next(), total_len=400),     # 14 L3: length > frame
        good_udp(),
        raw_ipv4_frame(1, icmp_echo, ident.next()),      # 16 L4: ICMP ping
        good_udp(),
        raw_ipv4_frame(17, b"later fragment bytes", ident.next(),
                       flags_frag=0x00B9),               # 18 L4: IP fragment
        good_udp(),
        raw_ipv4_frame(6, tcp_bad_offset, ident.next()), # 20 L4: TCP offset 12 B
        good_udp(),
        raw_ipv4_frame(17, udp_too_long, ident.next()),  # 22 L4: UDP length 200
        good_udp(),
    ]
    return frames


# ---------------------------------------------------------------- bulk.pcap --
def build_bulk(count=1500):
    rng = random.Random(2026)          # fixed seed: same file every time
    ident = Ident(5000)
    hosts = ["news.example.com", "cdn.example.net", "mail.example.org",
             "api.example.com", "updates.example.io"]
    words = ("sensor reading ok temperature 41C battery 87 percent link up "
             "queue empty heartbeat sequence status nominal ").split()
    secrets = [
        "POST /login HTTP/1.1\r\nHost: portal.example.com\r\n\r\n"
        "username=frank&password=Bulk-Secret-1",
        "GET /mail HTTP/1.1\r\nHost: mail.example.org\r\n"
        "Cookie: mailsid=abc123def456\r\n\r\n",
        "GET /export?user=grace&pwd=Grace2026 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    ]
    frames = []
    for number in range(count):
        kind = number % 10
        if number in (250, 800, 1300):
            frames.append(http_from_client(ident, secrets[(number // 500) % 3],
                                           sport=52000 + number))
        elif kind in (0, 5):
            frames.append(dns_query(ident, rng.choice(hosts), number))
        elif kind in (1, 2, 3):
            body = " ".join(rng.choice(words) for _ in range(rng.randint(20, 180)))
            frames.append(http_from_server(
                ident, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body,
                dport=52000 + number % 64))
        elif kind == 4:
            frames.append(http_from_client(
                ident, f"GET /page/{number} HTTP/1.1\r\nHost: {rng.choice(hosts)}\r\n\r\n",
                sport=52000 + number % 64))
        elif kind == 7 and number % 70 == 7:
            frames.append(arp_frame())
        else:
            reading = " ".join(rng.choice(words) for _ in range(rng.randint(4, 30)))
            frames.append(udp_from_client(ident, 5140, reading.encode(),
                                          sport=41000 + number % 16))
    return frames


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    for name, builder in (("secrets.pcap", build_secrets),
                          ("malformed.pcap", build_malformed),
                          ("bulk.pcap", build_bulk)):
        frames = builder()
        path = os.path.join(OUT_DIR, name)
        write_pcap(path, frames)
        print(f"wrote {len(frames):5d} frames, {sum(map(len, frames)):7d} bytes "
              f"to {os.path.relpath(path)}")

#!/usr/bin/env python3
"""
gen_canary_pcaps.py
------------------------------------------------------------------------------
Generates the PrivGate acceptance-test captures (AT-3 canaries, AT-4 decoys)
and their canary manifests (docs/INTERFACES.md "Simulator canary manifest").
Everything is synthetic and deterministic for a given --seed.

    python3 tools/gen_canary_pcaps.py                 # -> tests/datasets/
    python3 tools/gen_canary_pcaps.py --out-dir /tmp/x --seed 7

  canary_splits.pcap/.jsonl  every HTTP / form / query / header / JSON rule
                             type (password, passwd, pwd, token, api_key,
                             secret, session, Authorization Bearer + Basic,
                             Cookie, Set-Cookie, e-mail, phone, card, cvv,
                             VIN, GPS number + string, JSON number password,
                             driver/user ids, AI unknown-key secret) sent in
                             a TCP flow whose payload is split across TWO
                             in-order segments, at EVERY split position from
                             inside the key to the end of the value. One
                             flow (own source port, full handshake) per
                             position; 16 flows are open at the same time.
  canary_mqtt.pcap/.jsonl    MQTT 3.1.1 on 1883: CONNECT client id /
                             username / password split at every position,
                             PUBLISH topic VIN, payload GPS / driver_id / AI
                             key split at every position, 3 PUBLISH packets
                             in one segment, one PUBLISH packet split across
                             two segments at every byte (incl. inside the
                             remaining-length varint), a QoS 1 PUBLISH.
  canary_decoys.pcap/.jsonl  AT-4: timestamps, odometer, speed, compass=,
                             bypass_valve=, passenger_count=, UUID
                             request_id, fault codes, non-Luhn 16-digit
                             counter, over HTTP / MQTT / UDP, also right
                             after a masked value that is split across
                             segments (continuation must stop in time).
                             Decoy lines carry "count" = occurrences in the
                             input (TCP streams + UDP payloads).
  canary_ai.pcap/.jsonl      secrets under keys NO rule knows (diag_blob,
                             x_ctx, bk, ...): base64, base64url, hex,
                             JWT-shaped and mixed tokens in JSON, forms,
                             query strings, custom headers, MQTT and UDP,
                             next to ML decoys (UUIDs, versions, ISO times).

Manifest canary fields (see tools/README.md for the exact semantics):
  secret      bytes that must never appear in any stored file
  flow, seq   client flow "ip:port>ip:port" and absolute TCP sequence number
              of secret[0]: check_leaks.py compares the stored stream at that
              position and so also finds a leaked TAIL after a split
  keep        [[start,end),...] character ranges of secret allowed to survive
  policy_min  lowest policy under which the canary must be masked

Repo rules: invented VIN maker codes (ZQX, PGV, NWF), example.com mail,
made-up names, test-range card numbers, generic random tokens only (no real
provider key formats). Python 3 standard library only.
------------------------------------------------------------------------------
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcaplib import (TcpConversation, rebuild_streams, read_pcap,  # noqa: E402
                     udp_frame, write_pcap)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(ROOT, "tests", "datasets")
CLIENT_IP, SERVER_IP = "10.0.0.2", "10.0.0.1"
HTTP_PORT, MQTT_PORT, UDP_PORT = 8080, 1883, 5555
START_TS = 1796716800.0                 # fixed: identical files every run
CONCURRENT_FLOWS = 16

MAKERS = ["ZQX", "PGV", "NWF"]          # invented maker codes
VIN_CHARS = "ABCDEFGHJKLMNPRSTUVWXYZ0123456789"
FIRST = ["amara", "lena", "tomas", "yuki", "nora", "ravi", "ines", "oskar"]
LAST = ["okafor", "lindqvist", "marchetti", "haddad", "novak", "sorensen"]
AI_KEYS = ["diag_blob", "x_ctx", "bk", "aux", "ctx2", "blobz", "k9", "trace_aux"]


# ------------------------------------------------------------ fake values --
class Fake:
    """Deterministic generator of fake, clearly synthetic values."""

    def __init__(self, seed: int):
        self.rng = random.Random(seed)

    def choice(self, seq):
        return self.rng.choice(seq)

    def chars(self, alphabet: str, n: int) -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(n))

    def password(self) -> str:
        body = self.chars("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789",
                          self.rng.randint(11, 15))
        return body[:4] + self.choice("!_-.") + body[4:]

    def token(self, n: int = 32) -> str:
        return self.chars("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", n)

    def hexs(self, n: int = 32) -> str:
        return self.chars("0123456789abcdef", n)

    def b64(self, nbytes: int = 30, url: bool = False) -> str:
        raw = bytes(self.rng.randrange(256) for _ in range(nbytes))
        enc = base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)
        return enc.decode().rstrip("=") if url else enc.decode()

    def jwt_like(self) -> str:
        def seg(obj):
            return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":"))
                                            .encode()).decode().rstrip("=")
        return (seg({"alg": "HS256", "typ": "JWT"}) + "." +
                seg({"sub": "nw" + self.chars("0123456789", 5), "fleet": "northwind"}) +
                "." + self.b64(24, url=True))

    def vin(self) -> str:
        maker = self.choice(MAKERS)
        rest = list(self.chars(VIN_CHARS, 14))
        vin = list(maker) + rest
        vin[8] = vin_check_digit("".join(vin))
        return "".join(vin)

    def card(self, sep: str = "") -> str:
        digits = "400000" + self.chars("0123456789", 9)
        digits += luhn_digit(digits)
        if sep:
            return sep.join(digits[i:i + 4] for i in range(0, 16, 4))
        return digits

    def cvv(self) -> str:
        return self.chars("123456789", 3)

    def phone(self) -> str:
        return "+49151" + self.chars("123456789", 8)

    def name(self) -> Tuple[str, str]:
        return self.choice(FIRST), self.choice(LAST)

    def email_local(self) -> str:
        first, last = self.name()
        return f"{first}.{last}{self.rng.randint(10, 99)}"

    def coord(self, low: float, high: float, neg: bool = False) -> str:
        while True:
            text = f"{self.rng.uniform(low, high):.6f}"
            frac = text.split(".")[1]
            if frac[2] != "0" and frac[5] != "0" and frac[0] != "0":
                return ("-" if neg else "") + text

    def uuid(self) -> str:
        h = self.hexs(32)
        h = h[:12] + "4" + h[13:16] + self.choice("89ab") + h[17:]
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

    def driver_id(self) -> str:
        return "drv_" + self.chars("123456789", 8)

    def username(self) -> str:
        first, last = self.name()
        return f"nw.{first}.{last}{self.rng.randint(1, 9)}"


def luhn_digit(partial: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def luhn_ok(number: str) -> bool:
    return luhn_digit(number[:-1]) == number[-1]


def vin_check_digit(vin: str) -> str:
    values = {c: v for c, v in zip("ABCDEFGHJKLMNPRSTUVWXYZ",
                                   [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 7, 9, 2,
                                    3, 4, 5, 6, 7, 8, 9])}
    values["Q"] = 8                      # invented code: Q is not a real VIN char
    weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
    total = sum((int(c) if c.isdigit() else values.get(c, 0)) * w
                for c, w in zip(vin, weights))
    rem = total % 11
    return "X" if rem == 10 else str(rem)


# --------------------------------------------------------------- messages --
class Msg:
    """A payload under construction plus the canaries placed in it."""

    def __init__(self, proto: str = "HTTP"):
        self.buf = bytearray()
        self.proto = proto
        self.canaries: List[dict] = []     # start, secret, type, keep, policy_min
        self.marks: Dict[str, int] = {}

    def __len__(self):
        return len(self.buf)

    def add(self, data) -> "Msg":
        self.buf += data.encode() if isinstance(data, str) else data
        return self

    def mark(self, name: str) -> "Msg":
        self.marks[name] = len(self.buf)
        return self

    def canary_at(self, start: int, secret: str, ctype: str, keep=None,
                  policy_min: str = "lenient") -> None:
        assert self.buf[start:start + len(secret)] == secret.encode(), secret
        self.canaries.append({"start": start, "secret": secret, "type": ctype,
                              "keep": keep or [], "policy_min": policy_min})

    def secret(self, value: str, ctype: str, keep=None, policy_min="lenient") -> "Msg":
        start = len(self.buf)
        self.add(value)
        self.canary_at(start, value, ctype, keep, policy_min)
        return self

    def vin(self, vin: str, ctx_len: int) -> "Msg":
        """Add a VIN; ctx_len = bytes of key context right before it."""
        start = len(self.buf)
        self.add(vin)
        self.canary_at(start + 3, vin[3:], "vin")
        if ctx_len:
            ctx = bytes(self.buf[start - ctx_len:start]).decode()
            self.canary_at(start - ctx_len, ctx + vin[:3], "vin_maker",
                           [[0, ctx_len]], "strict")
        return self

    def gps(self, coord: str, ctype: str = "gps") -> "Msg":
        start = len(self.buf)
        self.add(coord)
        dot = coord.index(".")
        self.canary_at(start, coord, ctype, [[0, dot + 4]], "lenient")
        self.canary_at(start, coord[:dot + 4], ctype + "_3dec", [[0, dot + 3]], "standard")
        self.canary_at(start, coord[:dot + 3], ctype + "_2dec", [], "strict")
        return self

    def card(self, card: str) -> "Msg":
        start = len(self.buf)
        self.add(card)
        self.canary_at(start, card[:-4], "card")
        return self

    def extend(self, other: "Msg") -> "Msg":
        shift = len(self.buf)
        self.buf += other.buf
        for c in other.canaries:
            self.canaries.append(dict(c, start=c["start"] + shift))
        for name, pos in other.marks.items():
            self.marks.setdefault(name, pos + shift)
        return self


def http_request(method: str, path: str, body: Optional[Msg] = None,
                 ctype: str = "application/json", headers: Optional[Msg] = None) -> Msg:
    msg = Msg("HTTP").add(f"{method} {path} HTTP/1.1\r\nHost: fleet.example.com:8080\r\n"
                          "User-Agent: northwind-tcu/2.14\r\n")
    if headers is not None:
        msg.extend(headers)
    if body is not None:
        msg.add(f"Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n")
        msg.extend(body)
    else:
        msg.add("\r\n")
    return msg


def request_line(path_msg: Msg) -> Msg:
    """GET with a query string under construction in path_msg."""
    msg = Msg("HTTP").add("GET ")
    msg.extend(path_msg)
    msg.add(" HTTP/1.1\r\nHost: fleet.example.com:8080\r\nAccept: application/json\r\n\r\n")
    return msg


def json_field(body: Msg, key: str, adder, quote: bool = True, last: bool = False) -> None:
    """Add "key":value to a JSON body; marks key_start / value_end."""
    body.add('"').mark("key_start").add(f'{key}":')
    if quote:
        body.add('"')
    body.mark("value_start")
    adder(body)
    body.mark("value_end")
    if quote:
        body.add('"')
    if not last:
        body.add(",")


# ---------------------------------------------------- split-case builders --
def split_cases(f: Fake):
    """(name, builder) pairs. A builder returns a Msg with marks key_start
    and value_end: the split positions are key_start+1 .. value_end."""
    def form_login(key):
        def build():
            body = Msg().add("email=").secret(f.email_local(), "email").add("%40example.com&")
            body.mark("key_start").add(f"{key}=").secret(f.password(), "password").mark("value_end")
            body.add("&remember=1")
            return http_request("POST", "/api/v1/login", body,
                                "application/x-www-form-urlencoded")
        return build

    def query(key, ctype, value_fn):
        def build():
            path = Msg().add("/api/v1/sync?fmt=json&").mark("key_start").add(f"{key}=")
            path.secret(value_fn(), ctype).mark("value_end").add("&page=2")
            return request_line(path)
        return build

    def header(name, scheme, value_fn, ctype):
        def build():
            hdr = Msg().mark("key_start").add(f"{name}: {scheme}")
            hdr.secret(value_fn(), ctype).mark("value_end").add("\r\nAccept: */*\r\n")
            return http_request("GET", "/api/v1/vehicles/status", headers=hdr)
        return build

    def cookie():
        hdr = Msg().mark("key_start").add("Cookie: sid=").secret(f.hexs(32), "cookie")
        hdr.mark("value_end").add("; theme=dark\r\n")
        return http_request("GET", "/portal/home", headers=hdr)

    def json_body(key, adder, quote=True, path="/api/v1/profile"):
        def build():
            body = Msg().add('{"fleet":"northwind",')
            json_field(body, key, adder, quote)
            body.add('"ok":true}')
            return http_request("POST", path, body)
        return build

    def form_payment(which):
        def build():
            body = Msg().add("amount=49.90&")
            if which == "card":
                body.mark("key_start")
            body.add("card_number=").card(f.card())
            if which == "card":
                body.mark("value_end")
            body.add("&")
            cvv = f.cvv()
            start = len(body)
            if which == "cvv":
                body.mark("key_start")
            body.add("cvv=" + cvv)
            body.canary_at(start, "cvv=" + cvv, "cvv", [[0, 4]])
            if which == "cvv":
                body.mark("value_end")
            body.add("&exp=12%2F29")
            return http_request("POST", "/api/v1/pay", body,
                                "application/x-www-form-urlencoded")
        return build

    def vin_query():
        path = Msg().add("/api/v1/vehicle?").mark("key_start").add("vin=")
        path.vin(f.vin(), 4).mark("value_end").add("&lang=en")
        return request_line(path)

    def phone_text():
        body = Msg().add('{"note":"call ').mark("key_start").secret(f.phone(), "phone")
        body.mark("value_end").add(' after 6pm","ok":true}')
        body.marks["key_start"] -= 1         # split from the space before the number
        return http_request("POST", "/api/v1/notes", body)

    return [
        ("form password=", form_login("password")),
        ("form passwd=", form_login("passwd")),
        ("form pass=", form_login("pass")),
        ("query pwd=", query("pwd", "password", f.password)),
        ("query token=", query("token", "token", lambda: f.token(32))),
        ("query api_key=", query("api_key", "token", lambda: f.hexs(32))),
        ("query secret=", query("secret", "token", lambda: f.token(24))),
        ("query session=", query("session", "token", lambda: f.hexs(24))),
        ("header Authorization Bearer", header("Authorization", "Bearer ", f.jwt_like, "authorization")),
        ("header Authorization Basic", header("Authorization", "Basic ",
                                              lambda: f.b64(18), "authorization")),
        ("header Cookie", cookie),
        ("json email", json_body("email", lambda b: b.secret(f.email_local(), "email")
                                 .add("@example.com"))),
        ("json phone", json_body("phone", lambda b: b.secret(f.phone(), "phone"))),
        ("text phone", phone_text),
        ("form card_number", form_payment("card")),
        ("form cvv", form_payment("cvv")),
        ("json card spaced", json_body("card", lambda b: b.card(f.card(" ")), path="/api/v1/pay")),
        ("json vin", json_body("vin", lambda b: b.vin(f.vin(), 7))),
        ("query vin=", vin_query),
        ("json lat number", json_body("lat", lambda b: b.gps(f.coord(47.5, 54.5)), quote=False)),
        ("json lon number negative", json_body("lon", lambda b: b.gps(f.coord(3.1, 8.9, True)),
                                               quote=False)),
        ("json latitude string", json_body("latitude", lambda b: b.gps(f.coord(47.5, 54.5)))),
        ("json password", json_body("password", lambda b: b.secret(f.password(), "password"))),
        ("json password number", json_body("password", lambda b: b.secret(
            f.chars("123456789", 8), "password"), quote=False)),
        ("json token", json_body("token", lambda b: b.secret(f.token(28), "token"))),
        ("json api_key", json_body("api_key", lambda b: b.secret(f.hexs(32), "token"))),
        ("json secret", json_body("secret", lambda b: b.secret(f.b64(21), "token"))),
        ("json username", json_body("username", lambda b: b.secret(f.username(), "id"))),
        ("json driver_id", json_body("driver_id", lambda b: b.secret(f.driver_id(), "id"))),
        ("json AI diag_blob", json_body("diag_blob", lambda b: b.secret(
            f.b64(30), "ai", policy_min="standard"))),
        ("json AI x_ctx", json_body("x_ctx", lambda b: b.secret(
            f.hexs(40), "ai", policy_min="standard"))),
        # red team 2026-12-09 (results/redteam.md)
        ("json camelCase clientSecret", json_body("clientSecret", lambda b: b.secret(
            f.token(24), "token"))),
        ("json camelCase accessToken", json_body("accessToken", lambda b: b.secret(
            f.token(28), "token"))),
        ("query url-encoded pass%77ord=", query("pass%77ord", "password", f.password)),
        ("json url userinfo password", json_body("broker_url", lambda b: b.add("mqtt://svc:")
                                                 .secret(f.password(), "password")
                                                 .add("@broker.local:1883"))),
    ]


# ------------------------------------------------------------ flow writer --
class Capture:
    """Collects frames and manifest lines for one dataset."""

    def __init__(self, name: str, f: Fake):
        self.name = name
        self.f = f
        self.frames: List[bytes] = []
        self.manifest: List[dict] = []
        self.next_port = 40000
        self.ident = 1
        self.flows = 0

    def new_conv(self, dport: int) -> TcpConversation:
        port = self.next_port
        self.next_port += 1
        if self.next_port > 64999:
            raise SystemExit("too many flows for one client address")
        self.flows += 1
        return TcpConversation(CLIENT_IP, port, SERVER_IP, dport,
                               isn=self.f.rng.randrange(1 << 32),
                               server_isn=self.f.rng.randrange(1 << 32),
                               ident=self.f.rng.randrange(1 << 16))

    def record(self, conv: TcpConversation, msg: Msg, seq0: int, case: str,
               split: Optional[int] = None, direction: str = "c2s") -> None:
        if direction == "c2s":
            flow = f"{conv.cip}:{conv.cport}>{conv.sip}:{conv.sport}"
        else:
            flow = f"{conv.sip}:{conv.sport}>{conv.cip}:{conv.cport}"
        for c in msg.canaries:
            entry = {"kind": "canary", "type": c["type"], "secret": c["secret"],
                     "proto": msg.proto, "flow": flow,
                     "seq": (seq0 + c["start"]) & 0xFFFFFFFF, "case": case}
            if c["keep"]:
                entry["keep"] = c["keep"]
            if c["policy_min"] != "lenient":
                entry["policy_min"] = c["policy_min"]
            if split is not None:
                entry["split"] = split
            entry["id"] = f"{self.name}/{len(self.manifest):05d}"
            self.manifest.append(entry)

    def split_flows(self, case: str, builder, dport: int, prefix: Optional[Msg] = None) -> None:
        """One flow per split position of builder()'s message."""
        probe = builder()
        span = probe.marks["value_end"] - probe.marks["key_start"]
        jobs = []
        for rel in range(1, span + 1):
            for _ in range(500):            # fresh secrets, same field length
                msg = builder()
                if msg.marks["value_end"] - msg.marks["key_start"] == span:
                    break
            else:
                raise SystemExit(f"{case}: cannot rebuild a field of {span} bytes")
            k = msg.marks["key_start"] + rel
            vstart = msg.marks.get("value_start")
            if vstart is None:
                starts = [c["start"] for c in msg.canaries
                          if c["start"] >= msg.marks["key_start"]]
                vstart = min(starts) if starts else msg.marks["value_end"]
            jobs.append((msg, k, k - vstart))
        self._run_two_segment_jobs(case, jobs, dport, prefix)

    def _run_two_segment_jobs(self, case, jobs, dport, prefix_fn=None) -> None:
        for i in range(0, len(jobs), CONCURRENT_FLOWS):
            batch = jobs[i:i + CONCURRENT_FLOWS]
            convs = [self.new_conv(dport) for _ in batch]
            for conv in convs:
                self.frames += conv.handshake()
            if prefix_fn is not None:        # e.g. MQTT CONNECT before PUBLISH
                for conv in convs:
                    pre = prefix_fn()
                    self.record(conv, pre, conv.next_seq, case + " (prefix)")
                    self.frames += conv.send(bytes(pre.buf)) + conv.server_ack()
            seq0s = []
            for conv, (msg, k, _) in zip(convs, batch):
                seq0s.append(conv.next_seq)
                self.frames += conv.send(bytes(msg.buf[:k]))
            for conv, (msg, k, _) in zip(convs, batch):
                self.frames += conv.send(bytes(msg.buf[k:]))
            for conv, seq0, (msg, k, rel) in zip(convs, seq0s, batch):
                self.record(conv, msg, seq0, case, split=rel)
                self.frames += conv.server_ack() + conv.close()

    def whole(self, conv: TcpConversation, msg: Msg, case: str) -> None:
        self.record(conv, msg, conv.next_seq, case)
        self.frames += conv.send(bytes(msg.buf)) + conv.server_ack()

    def udp(self, msg: Msg, case: str, sport: int = 45555) -> None:
        for c in msg.canaries:
            entry = {"kind": "canary", "type": c["type"], "secret": c["secret"],
                     "proto": "UDP", "case": case}
            if c["policy_min"] != "lenient":
                entry["policy_min"] = c["policy_min"]
            entry["id"] = f"{self.name}/{len(self.manifest):05d}"
            self.manifest.append(entry)
        self.ident += 1
        self.frames.append(udp_frame(CLIENT_IP, SERVER_IP, sport, UDP_PORT,
                                     bytes(msg.buf), self.ident))

    def write(self, out_dir: str, decoys: Optional[List[dict]] = None, seed: int = 0) -> None:
        pcap = os.path.join(out_dir, self.name + ".pcap")
        write_pcap(pcap, self.frames, start_ts=START_TS, step=0.0005)
        lines = [{"kind": "meta", "dataset": self.name, "seed": seed,
                  "generator": "tools/gen_canary_pcaps.py", "flows": self.flows,
                  "frames": len(self.frames)}]
        lines += self.manifest
        if decoys:
            lines += count_decoys(pcap, decoys)
        with open(os.path.join(out_dir, self.name + ".jsonl"), "w") as out:
            for line in lines:
                out.write(json.dumps(line, separators=(",", ":")) + "\n")
        n_c = sum(1 for m in self.manifest if m["kind"] == "canary")
        print(f"wrote {os.path.relpath(pcap)}: {len(self.frames):6d} frames, "
              f"{self.flows:5d} TCP flows, {n_c:5d} canaries, {len(decoys or [])} decoys")


def count_decoys(pcap: str, decoys: List[dict]) -> List[dict]:
    """Add "count" = occurrences in rebuilt TCP streams + UDP payloads."""
    streams, udp = rebuild_streams(read_pcap(pcap).records)
    blobs = [bytes(s.data) for s in streams] + [p.payload for p in udp]
    out = []
    for d in decoys:
        val = d["value"].encode()
        count = sum(b.count(val) for b in blobs)
        if count == 0:
            raise SystemExit(f"decoy not in capture: {d['value']}")
        out.append(dict(d, count=count))
    return out


# ------------------------------------------------------------- MQTT bytes --
def mqtt_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n % 128, n // 128
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def mqtt_str(msg: Msg, text: str, ctype: Optional[str] = None, mark: bool = False) -> None:
    if mark:
        msg.mark("key_start")
    msg.add(len(text.encode()).to_bytes(2, "big"))
    if ctype:
        msg.secret(text, ctype)
    else:
        msg.add(text)
    if mark:
        msg.mark("value_end")


def mqtt_connect(f: Fake, vin: str, split_field: Optional[str] = None) -> Msg:
    var = Msg("MQTT").add(b"\x00\x04MQTT\x04\xc2\x00\x3c")
    cid = f"nwf-{vin}-tcu"
    start = len(var) + 2
    mqtt_str(var, cid, None, split_field == "client_id")
    var.canary_at(start, cid, "mqtt_client_id", [[4, 7]])   # maker code may stay
    var.canary_at(start + 7, vin[3:], "vin")
    mqtt_str(var, f.username(), "mqtt_username", split_field == "username")
    mqtt_str(var, f.password(), "mqtt_password", split_field == "password")
    msg = Msg("MQTT").add(b"\x10" + mqtt_varint(len(var)))
    msg.extend(var)
    return msg


def telemetry_json(f: Fake, body: Msg, vin: str, split_key: Optional[str] = None,
                   decoys: bool = True) -> None:
    def field(key, adder, quote=True, last=False):
        if split_key == key:
            json_field(body, key, adder, quote, last)
        else:
            body.add(f'"{key}":' + ('"' if quote else ""))
            adder(body)
            body.add(('"' if quote else "") + ("" if last else ","))
    body.add("{")
    field("vin", lambda b: b.vin(vin, 7))
    field("lat", lambda b: b.gps(f.coord(47.5, 54.5)), quote=False)
    field("lon", lambda b: b.gps(f.coord(6.1, 14.9)), quote=False)
    if decoys:
        body.add('"speed_kph":87.4,"odometer_km":123456,')
    field("driver_id", lambda b: b.secret(f.driver_id(), "id"))
    key = f.choice(AI_KEYS) if split_key != "bk" else "bk"
    field(key, lambda b: b.secret(f.b64(27) if key != "bk" else f.jwt_like(), "ai",
                                  policy_min="standard"))
    body.add('"fault_codes":["P0420"]}')


def mqtt_publish(f: Fake, vin: str, split: Optional[str] = None, qos: int = 0) -> Msg:
    var = Msg("MQTT")
    topic = f"fleet/{vin}/telemetry"
    if split == "topic":
        var.mark("key_start")
    var.add(len(topic).to_bytes(2, "big")).add("fleet/").vin(vin, 6).add("/telemetry")
    if split == "topic":
        var.mark("value_end")
    if qos:
        var.add(b"\x00\x2a")
    telemetry_json(f, var, vin, split if split != "topic" else None)
    msg = Msg("MQTT").add(bytes([0x30 | (qos << 1)]) + mqtt_varint(len(var)))
    msg.extend(var)
    return msg


# --------------------------------------------------------------- datasets --
def build_splits(f: Fake) -> Capture:
    cap = Capture("canary_splits", f)
    for case, builder in split_cases(f):
        cap.split_flows(case, builder, HTTP_PORT)
    # Set-Cookie in a server answer, split at every position
    k = 0
    while True:
        conv = cap.new_conv(HTTP_PORT)
        cap.frames += conv.handshake()
        cap.frames += conv.send(bytes(http_request("GET", "/portal/login").buf))
        body = Msg().add("HTTP/1.1 302 Found\r\nLocation: /home\r\n").mark("key_start")
        body.add("Set-Cookie: session=").secret(f.hexs(32), "cookie").mark("value_end")
        body.add("; HttpOnly\r\nContent-Length: 0\r\n\r\n")
        k0, k1 = body.marks["key_start"] + 1, body.marks["value_end"]
        pos = k0 + k
        seq0 = conv.server_seq
        cap.frames += conv.server_send(bytes(body.buf[:pos]))
        cap.frames += conv.server_send(bytes(body.buf[pos:]))
        cap.record(conv, body, seq0, "header Set-Cookie (server)",
                   split=pos - (k1 - 32), direction="s2c")
        cap.frames += conv.close()
        k += 1
        if pos >= k1:
            break
    return cap


def build_mqtt(f: Fake) -> Capture:
    cap = Capture("canary_mqtt", f)
    for field_name in ("client_id", "username", "password"):
        cap.split_flows(f"mqtt CONNECT {field_name}",
                        lambda fn=field_name: mqtt_connect(f, f.vin(), fn), MQTT_PORT)
    for key in ("topic", "lat", "driver_id", "bk"):
        cap.split_flows(f"mqtt PUBLISH {key}",
                        lambda k=key: mqtt_publish(f, f.vin(), k), MQTT_PORT,
                        prefix=lambda: mqtt_connect(f, f.vin()))
    # 3 PUBLISH packets per segment, several segments in one flow
    conv = cap.new_conv(MQTT_PORT)
    cap.frames += conv.handshake()
    vin = f.vin()
    cap.whole(conv, mqtt_connect(f, vin), "mqtt CONNECT")
    for _ in range(4):
        three = Msg("MQTT")
        for _ in range(3):
            three.extend(mqtt_publish(f, vin))
        cap.whole(conv, three, "mqtt 3 PUBLISH in one segment")
    cap.whole(conv, mqtt_publish(f, vin, qos=1), "mqtt PUBLISH QoS 1")
    cap.frames += conv.close()
    # one PUBLISH split across two segments at every byte; a whole packet
    # before it in segment 1 and another after it in segment 2
    probe = mqtt_publish(f, f.vin())
    jobs = []
    for k in range(1, len(probe)):
        vin = f.vin()
        msg = Msg("MQTT").extend(mqtt_publish(f, vin))
        first = len(msg)
        target = mqtt_publish(f, vin)
        # keep the packet the same size so k walks every byte of it
        while len(target) != len(probe):
            target = mqtt_publish(f, vin)
        msg.extend(target)
        msg.extend(mqtt_publish(f, vin))
        jobs.append((msg, first + k, k))
    cap._run_two_segment_jobs("mqtt PUBLISH packet split", jobs, MQTT_PORT,
                              lambda: mqtt_connect(f, f.vin()))
    return cap


DECOYS = [
    ("speed", '"speed_kph":87.4'),
    ("odometer", '"odometer_km":123456'),
    ("timestamp", '"ts":"2026-12-08T10:15:30.250Z"'),
    ("timestamp", "2026-12-08T10:16:02.875Z"),
    ("timestamp", "Date: Tue, 08 Dec 2026 10:15:30 GMT"),
    ("compass", "compass=north"),
    ("compass", '"compass":"north"'),
    ("word_boundary", "bypass_valve=open"),
    ("word_boundary", "passenger_count=3"),
    ("fault_code", '"P0420"'),
    ("fault_code", "dtc=P0420"),
    ("battery", '"battery_temp_c":[31.5,32.0,30.75]'),
    ("number", '"rpm":2150'),
    ("non_luhn", "frame_counter=4000001234567890"),
]


def build_decoys(f: Fake) -> Tuple[Capture, List[dict]]:
    cap = Capture("canary_decoys", f)
    assert not luhn_ok("4000001234567890")
    uuids = [f.uuid() for _ in range(4)]
    decoys = [{"kind": "decoy", "type": t, "value": v} for t, v in DECOYS]
    decoys += [{"kind": "decoy", "type": "uuid", "value": f'"request_id":"{u}"',
                "policy_max": "standard"} for u in uuids]
    vin = f.vin()

    def telemetry(uuid):
        body = Msg().add('{"ts":"2026-12-08T10:15:30.250Z","request_id":"' + uuid + '",')
        body.add('"vin":').add('"').vin(vin, 7).add('",')
        body.add('"speed_kph":87.4,"odometer_km":123456,"compass":"north",'
                 '"battery_temp_c":[31.5,32.0,30.75],"rpm":2150,"fault_codes":["P0420"],')
        body.add('"lat":').gps(f.coord(47.5, 54.5)).add(',"lon":').gps(f.coord(6.1, 14.9))
        body.add("}")
        return body

    conv = cap.new_conv(HTTP_PORT)
    cap.frames += conv.handshake()
    cap.whole(conv, http_request("POST", "/api/v1/telemetry", telemetry(uuids[0])),
              "decoys http json")
    form = Msg().add("compass=north&bypass_valve=open&passenger_count=3&dtc=P0420&"
                     "frame_counter=4000001234567890&password=").secret(f.password(), "password")
    form.add("&ts=2026-12-08T10:16:02.875Z")
    cap.whole(conv, http_request("POST", "/api/v1/trip", form,
                                 "application/x-www-form-urlencoded"), "decoys http form")
    cap.frames += conv.server_send(b"HTTP/1.1 200 OK\r\nDate: Tue, 08 Dec 2026 10:15:30 GMT\r\n"
                                   b"Content-Length: 0\r\n\r\n")
    cap.frames += conv.close()
    # MQTT
    conv = cap.new_conv(MQTT_PORT)
    cap.frames += conv.handshake()
    cap.whole(conv, mqtt_connect(f, vin), "decoys mqtt connect")
    var = Msg("MQTT").add(len(f"fleet/{vin}/telemetry").to_bytes(2, "big"))
    var.add("fleet/").vin(vin, 6).add("/telemetry").extend(telemetry(uuids[1]))
    pub = Msg("MQTT").add(b"\x30" + mqtt_varint(len(var))).extend(var)
    cap.whole(conv, pub, "decoys mqtt publish")
    cap.frames += conv.close()
    # UDP
    cap.udp(telemetry(uuids[2]), "decoys udp json")
    # continuation must stop at the end of the value: decoys right after a
    # masked value that is split across two segments, at every position
    def after_split():
        body = Msg().mark("key_start").add("password=").secret(f.password(), "password")
        body.mark("value_end").add("&compass=north&bypass_valve=open&passenger_count=3")
        return http_request("POST", "/api/v1/settings", body,
                            "application/x-www-form-urlencoded")
    cap.split_flows("decoys after split password", after_split, HTTP_PORT)

    def after_split_json():
        body = Msg().add("{")
        json_field(body, "token", lambda b: b.secret(f.token(24), "token"))
        body.add('"speed_kph":87.4,"odometer_km":123456,"request_id":"' + uuids[3] + '"}')
        return http_request("POST", "/api/v1/ping", body)
    cap.split_flows("decoys after split json token", after_split_json, HTTP_PORT)
    return cap, decoys


def build_ai(f: Fake) -> Tuple[Capture, List[dict]]:
    cap = Capture("canary_ai", f)
    shapes = [("base64", lambda: f.b64(30)), ("base64url", lambda: f.b64(33, url=True)),
              ("hex32", lambda: f.hexs(32)), ("hex40", lambda: f.hexs(40)),
              ("hex64", lambda: f.hexs(64)), ("jwt_like", f.jwt_like),
              ("mixed", lambda: f.token(f.rng.randint(20, 44)))]
    uuids = [f.uuid() for _ in range(3)]
    decoys = [{"kind": "decoy", "type": "uuid", "value": f'"request_id":"{u}"',
               "policy_max": "standard"} for u in uuids]
    decoys += [{"kind": "decoy", "type": "version", "value": '"firmware":"2.14.3-rc1"'},
               {"kind": "decoy", "type": "timestamp", "value": '"ts":"2026-12-08T10:15:30.250Z"'},
               {"kind": "decoy", "type": "model", "value": '"model":"Northwind E-Van 2"'},
               {"kind": "decoy", "type": "speed", "value": '"speed_kph":87.4'}]
    common = ('"ts":"2026-12-08T10:15:30.250Z","firmware":"2.14.3-rc1",'
              '"model":"Northwind E-Van 2","speed_kph":87.4,')

    conv = cap.new_conv(HTTP_PORT)
    cap.frames += conv.handshake()
    for i, key in enumerate(AI_KEYS):
        for shape, gen in shapes:
            case = f"ai {shape} under {key}"
            kind = (i + len(shape)) % 4
            if kind == 0:      # JSON body
                body = Msg().add("{" + common + f'"request_id":"{uuids[0]}","{key}":"')
                body.secret(gen(), "ai", policy_min="standard").add('"}')
                msg = http_request("POST", "/api/v1/diag", body)
            elif kind == 1:    # form body
                body = Msg().add(f"unit=tcu&{key}=").secret(gen(), "ai", policy_min="standard")
                body.add("&mode=full")
                msg = http_request("POST", "/api/v1/diag", body,
                                   "application/x-www-form-urlencoded")
            elif kind == 2:    # query string
                path = Msg().add(f"/api/v1/diag?unit=tcu&{key}=")
                path.secret(gen(), "ai", policy_min="standard").add("&mode=full")
                msg = request_line(path)
            else:              # custom header
                hdr = Msg().add(f"X-{key.replace('_', '-').title()}: ")
                hdr.secret(gen(), "ai", policy_min="standard").add("\r\n")
                msg = http_request("GET", "/api/v1/diag", headers=hdr)
            cap.whole(conv, msg, case)
    cap.frames += conv.close()

    conv = cap.new_conv(MQTT_PORT)
    cap.frames += conv.handshake()
    vin = f.vin()
    cap.whole(conv, mqtt_connect(f, vin), "ai mqtt connect")
    for key in AI_KEYS:
        shape, gen = f.choice(shapes)
        var = Msg("MQTT").add(len(f"fleet/{vin}/diag").to_bytes(2, "big"))
        var.add("fleet/").vin(vin, 6).add("/diag")
        var.add("{" + common + f'"request_id":"{uuids[1]}","{key}":"')
        var.secret(gen(), "ai", policy_min="standard").add('"}')
        cap.whole(conv, Msg("MQTT").add(b"\x30" + mqtt_varint(len(var))).extend(var),
                  f"ai mqtt {shape} under {key}")
    cap.frames += conv.close()

    for key in AI_KEYS:
        shape, gen = f.choice(shapes)
        body = Msg().add("{" + common + f'"request_id":"{uuids[2]}","{key}":"')
        body.secret(gen(), "ai", policy_min="standard").add('"}')
        cap.udp(body, f"ai udp {shape} under {key}")

    # an AI value split across two segments at every position
    def split_ai():
        body = Msg().add("{" + common)
        json_field(body, "bk", lambda b: b.secret(f.b64(30), "ai", policy_min="standard"))
        body.add('"ok":true}')
        return http_request("POST", "/api/v1/diag", body)
    cap.split_flows("ai split bk", split_ai, HTTP_PORT)
    return cap, decoys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out-dir", default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--only", choices=["splits", "mqtt", "decoys", "ai"])
    args = parser.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    todo = [args.only] if args.only else ["splits", "mqtt", "decoys", "ai"]
    for i, name in enumerate(("splits", "mqtt", "decoys", "ai")):
        f = Fake(args.seed * 100 + i)    # each dataset independent of the others
        if name not in todo:
            continue
        if name == "splits":
            build_splits(f).write(args.out_dir, seed=args.seed)
        elif name == "mqtt":
            build_mqtt(f).write(args.out_dir, seed=args.seed)
        elif name == "decoys":
            cap, decoys = build_decoys(f)
            cap.write(args.out_dir, decoys, seed=args.seed)
        else:
            cap, decoys = build_ai(f)
            cap.write(args.out_dir, decoys, seed=args.seed)
    return 0


if __name__ == "__main__":
    sys.exit(main())

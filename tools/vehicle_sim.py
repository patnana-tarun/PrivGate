#!/usr/bin/env python3
"""
vehicle_sim.py
------------------------------------------------------------------------------
Fake connected-vehicle fleet ("Northwind Test Fleet") for the PrivGate
bench. Runs on the laptop and streams test-bench traffic to the Pi (where
bench_sink accepts and discards it) so that privgw, capturing on the Pi's
interface, sees realistic data with known canaries and decoys:

  MQTT 3.1.1 / TCP 1883  CONNECT (client id with the VIN, username,
                         password), PUBLISH QoS 0 to fleet/<VIN>/telemetry
                         with GPS (6 decimals), speed, odometer, battery
                         temperatures, fault codes, ISO time, UUID
                         request_id, driver_id and sometimes a secret under
                         a key no rule knows (diag_blob, x_ctx, bk, ...:
                         "AI canaries", random base64 / hex / JWT-shaped,
                         made at run time); sometimes 3 PUBLISH in one send
  HTTP / TCP 8080        login form (e-mail + password), JSON API with
                         Authorization: Bearer + Cookie, payment form with a
                         Luhn-valid test card + cvv, profile with +49 phone,
                         query-string tokens
  UDP 5555               JSON telemetry with VIN + GPS
  decoys in every msg    "speed_kph":87.4, "odometer_km":123456, ISO times,
                         compass=north, UUID request_id, fault code P0420

Usage (bench: laptop 10.0.0.2 -> Pi 10.0.0.1; see tools/README.md):

    python3 tools/vehicle_sim.py --rate 20 --duration 300 --manifest run.jsonl
    python3 tools/vehicle_sim.py --split --count 500 --manifest split.jsonl
    python3 tools/vehicle_sim.py --numbered 10000 --rate 500        # AT-2
    python3 tools/vehicle_sim.py --target 127.0.0.1 --duration 10   # local

--manifest writes every injected canary (exact `secret`, plus flow and
stream offset for TCP so check_leaks.py also finds leaked tails) and every
decoy, in the docs/INTERFACES.md format. --split sends each message in two
TCP segments (TCP_NODELAY, two send() calls, a short pause), cut at a
random position from inside a key to the end of its secret value.
GET http://<raw-bind>:<raw-port>/raw (CORS *) returns the last 20 messages
(this laptop's own fake raw data) for the dashboard's RAW panel.

Python 3 standard library only. All data is invented.
------------------------------------------------------------------------------
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import random
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_canary_pcaps import (AI_KEYS, FIRST, LAST, Fake, Msg,  # noqa: E402
                              mqtt_varint)

RAW_ITEMS = 20
RAW_TEXT_MAX = 240


# ------------------------------------------------------------ the fleet ----
class Vehicle:
    """One fake vehicle with its (fake) driver account."""

    def __init__(self, f: Fake, index: int):
        self.f = f
        self.vin = f.vin()
        self.first, self.last = FIRST[index % len(FIRST)], LAST[index % len(LAST)]
        self.email_local = f"{self.first}.{self.last}{10 + index}"
        self.username = f"nw.{self.first}.{self.last}{index + 1}"
        self.password = f.password()
        self.client_id = f"nwf-{self.vin}-tcu"
        self.driver_id = f.driver_id()
        self.phone = f.phone()
        self.card = f.card(" " if index % 2 else "")
        self.cvv = f.cvv()
        self.lat = f.rng.uniform(47.6, 54.4)
        self.lon = f.rng.uniform(6.2, 14.8)
        self.bearer = f.jwt_like()
        self.cookie = f.hexs(32)
        self.api_token = f.token(32)

    def coord(self, which: str) -> str:
        """Next GPS coordinate (random walk), 6 decimals, never ending in 0
        and with a non-zero 3rd decimal (so every canary tier is testable)."""
        step = self.f.rng.uniform(-0.0004, 0.0004)
        if which == "lat":
            self.lat += step
            value = self.lat
        else:
            self.lon += step
            value = self.lon
        text = f"{value:.6f}"
        frac = list(text.split(".")[1])
        if frac[2] == "0":
            frac[2] = "5"
        if frac[5] == "0":
            frac[5] = "7"
        return text.split(".")[0] + "." + "".join(frac)


def iso_now() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class MessageFactory:
    """Builds payloads (Msg objects that know where their canaries are)."""

    def __init__(self, f: Fake, ai_rate: float):
        self.f = f
        self.ai_rate = ai_rate
        self.decoy_samples: List[dict] = []
        self.n = 0

    def ai_value(self) -> str:
        shape = self.f.rng.randrange(4)
        if shape == 0:
            return self.f.b64(self.f.rng.randint(24, 36))
        if shape == 1:
            return self.f.hexs(self.f.choice([32, 40, 64]))
        if shape == 2:
            return self.f.jwt_like()
        return self.f.b64(self.f.rng.randint(24, 33), url=True)

    def _common(self, body: Msg) -> None:
        """Decoys present in every JSON message."""
        self.n += 1
        ts, rid = iso_now(), self.f.uuid()
        body.add(f'"ts":"{ts}","request_id":"{rid}",'
                 '"speed_kph":87.4,"odometer_km":123456,"compass":"north",')
        if self.n % 25 == 1:              # sample of the per-message decoys
            self.decoy_samples.append({"kind": "decoy", "type": "timestamp",
                                       "value": f'"ts":"{ts}"', "sample": True})
            self.decoy_samples.append({"kind": "decoy", "type": "uuid",
                                       "value": f'"request_id":"{rid}"',
                                       "policy_max": "standard", "sample": True})

    def telemetry(self, v: Vehicle, body: Msg) -> None:
        body.add('{"vin":"').vin(v.vin, 7).add('",')
        self._common(body)
        body.add('"lat":').gps(v.coord("lat")).add(',"lon":').gps(v.coord("lon")).add(",")
        temps = ",".join(f"{self.f.rng.uniform(28, 36):.1f}" for _ in range(3))
        body.add(f'"battery_temp_c":[{temps}],"fault_codes":["P0420"],"driver_id":"')
        body.secret(v.driver_id, "id").add('"')
        if self.f.rng.random() < self.ai_rate:
            key = self.f.choice(AI_KEYS)
            body.add(f',"{key}":"').secret(self.ai_value(), "ai", policy_min="standard").add('"')
        body.add("}")

    # -- MQTT
    def mqtt_connect(self, v: Vehicle) -> Msg:
        var = Msg("MQTT").add(b"\x00\x04MQTT\x04\xc2\x00\x3c")
        var.add(len(v.client_id).to_bytes(2, "big"))
        start = len(var)
        var.add(v.client_id)
        var.canary_at(start, v.client_id, "mqtt_client_id", [[4, 7]])
        var.canary_at(start + 7, v.vin[3:], "vin")
        var.add(len(v.username).to_bytes(2, "big")).secret(v.username, "mqtt_username")
        var.add(len(v.password).to_bytes(2, "big")).secret(v.password, "mqtt_password")
        return Msg("MQTT").add(b"\x10" + mqtt_varint(len(var))).extend(var)

    def mqtt_publish(self, v: Vehicle) -> Msg:
        topic = f"fleet/{v.vin}/telemetry"
        var = Msg("MQTT").add(len(topic).to_bytes(2, "big")).add("fleet/").vin(v.vin, 6)
        var.add("/telemetry")
        self.telemetry(v, var)
        return Msg("MQTT").add(b"\x30" + mqtt_varint(len(var))).extend(var)

    # -- HTTP
    def http(self, v: Vehicle, kind: int) -> Msg:
        f = self.f
        head = "Host: fleet.example.com:8080\r\nUser-Agent: northwind-tcu/2.14\r\n"
        msg = Msg("HTTP")
        if kind == 0:                                     # login form
            body = Msg().add("email=").secret(v.email_local, "email").add("%40example.com")
            body.add("&password=").secret(v.password, "password")
            body.add("&compass=north&remember=1")
            msg.add(f"POST /api/v1/login HTTP/1.1\r\n{head}"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n").extend(body)
        elif kind == 1:                                   # JSON API, bearer + cookie + query token
            msg.add("GET /api/v1/vehicles/status?token=").secret(v.api_token, "token")
            msg.add(f"&page=1 HTTP/1.1\r\n{head}Authorization: Bearer ")
            msg.secret(v.bearer, "authorization").add("\r\nCookie: sid=")
            msg.secret(v.cookie, "cookie").add("; theme=dark\r\nAccept: application/json\r\n\r\n")
        elif kind == 2:                                   # payment form
            body = Msg().add("amount=49.90&card_number=").card(v.card)
            start = len(body) + 1
            body.add("&cvv=" + v.cvv)
            body.canary_at(start, "cvv=" + v.cvv, "cvv", [[0, 4]])
            body.add("&exp=12%2F29&dtc=P0420")
            msg.add(f"POST /api/v1/pay HTTP/1.1\r\n{head}"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n").extend(body)
        elif kind == 3:                                   # profile JSON
            body = Msg().add("{")
            self._common(body)
            body.add(f'"name":"{v.first.title()} {v.last.title()}","email":"')
            body.secret(v.email_local, "email").add('@example.com","phone":"')
            body.secret(v.phone, "phone").add('","vin":"').vin(v.vin, 7).add('","driver_id":"')
            body.secret(v.driver_id, "id").add('"}')
            msg.add(f"PUT /api/v1/profile HTTP/1.1\r\n{head}Authorization: Bearer ")
            msg.secret(v.bearer, "authorization")
            msg.add(f"\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
            msg.extend(body)
        else:                                             # telemetry upload
            body = Msg()
            self.telemetry(v, body)
            msg.add("POST /api/v1/telemetry?api_key=").secret(f.hexs(32), "token")
            msg.add(f" HTTP/1.1\r\n{head}Content-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n").extend(body)
        return msg

    def udp(self, v: Vehicle) -> Msg:
        body = Msg("UDP")
        self.telemetry(v, body)
        return body


# ---------------------------------------------------------- connections ----
class TcpLink:
    """One persistent TCP connection that reconnects when the sink drops."""

    def __init__(self, sim: "Simulator", proto: str, host: str, port: int):
        self.sim, self.proto, self.host, self.port = sim, proto, host, port
        self.sock: Optional[socket.socket] = None
        self.sent = 0                     # bytes sent on this connection
        self.flow = ""
        self.next_try = 0.0
        self.backoff = 0.5
        self.on_connect = None            # callable(link) -> None

    def ensure(self) -> bool:
        if self.sock is not None:
            return True
        now = time.monotonic()
        if now < self.next_try:
            return False
        try:
            sock = socket.create_connection((self.host, self.port), timeout=2.0)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(5.0)
            local, remote = sock.getsockname(), sock.getpeername()
        except OSError as exc:
            self.sim.note(f"{self.proto}: connect {self.host}:{self.port} failed ({exc}); "
                          f"retry in {self.backoff:.1f} s")
            self.next_try = now + self.backoff
            self.backoff = min(self.backoff * 2, 5.0)
            return False
        self.sock, self.sent, self.backoff = sock, 0, 0.5
        self.flow = f"{local[0]}:{local[1]}>{remote[0]}:{remote[1]}"
        self.sim.stats["connects"][self.proto] += 1
        if self.on_connect:
            self.on_connect(self)
        return self.sock is not None

    def drop(self, why: str) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        self.sim.stats["drops"][self.proto] += 1
        self.sim.note(f"{self.proto}: connection lost ({why}); reconnecting")
        self.next_try = time.monotonic() + self.backoff

    def drain(self) -> None:
        """Discard anything the sink sends back (CONNACK, HTTP answers)."""
        if self.sock is None:
            return
        try:
            self.sock.setblocking(False)
            while True:
                data = self.sock.recv(65536)
                if not data:
                    self.drop("closed by peer")
                    return
        except (BlockingIOError, InterruptedError):
            pass
        except OSError as exc:
            self.drop(str(exc))
            return
        if self.sock is not None:
            self.sock.settimeout(5.0)

    def send(self, msg: Msg, split: Optional[int] = None) -> bool:
        if not self.ensure():
            return False
        data = bytes(msg.buf)
        base = self.sent
        try:
            if split is not None and 0 < split < len(data):
                self.sock.sendall(data[:split])
                time.sleep(self.sim.rng.uniform(0.004, 0.02))
                self.sock.sendall(data[split:])
                self.sim.stats["split_sends"] += 1
            else:
                self.sock.sendall(data)
        except OSError as exc:
            self.drop(str(exc))
            return False
        self.sent += len(data)
        self.sim.record(msg, self.proto, f"{self.host}:{self.port}", self.flow, base)
        self.drain()
        return True


# ------------------------------------------------------------ simulator ----
class Simulator:
    def __init__(self, args):
        self.args = args
        self.rng = random.Random(args.seed + 1)
        self.f = Fake(args.seed)
        self.fleet = [Vehicle(self.f, i) for i in range(args.vehicles)]
        self.factory = MessageFactory(self.f, args.ai_rate)
        self.raw = collections.deque(maxlen=RAW_ITEMS)
        self.raw_lock = threading.Lock()
        self.stats = {"msgs": collections.Counter(), "bytes": collections.Counter(),
                      "canaries": collections.Counter(), "connects": collections.Counter(),
                      "drops": collections.Counter(), "failed": collections.Counter(),
                      "split_sends": 0}
        self.manifest = open(args.manifest, "w") if args.manifest else None
        self.seen_secrets = set()
        self.decoys_written = 0
        self.last_note = {}
        self.stop = False
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.mqtt = [TcpLink(self, "MQTT", args.target, args.mqtt_port) for _ in self.fleet]
        for link, v in zip(self.mqtt, self.fleet):
            link.on_connect = lambda l, v=v: self._mqtt_hello(l, v)
        self.http = TcpLink(self, "HTTP", args.target, args.http_port)
        self.write_static_decoys()

    # -- reporting
    def note(self, text: str) -> None:
        now = time.monotonic()
        if not self.args.quiet and now - self.last_note.get(text[:20], 0) > 5:
            print(f"[sim] {text}", file=sys.stderr)
            self.last_note[text[:20]] = now

    def _manifest(self, obj: dict) -> None:
        if self.manifest:
            self.manifest.write(json.dumps(obj, separators=(",", ":")) + "\n")

    def write_static_decoys(self) -> None:
        static = [("speed", '"speed_kph":87.4'), ("odometer", '"odometer_km":123456'),
                  ("compass", '"compass":"north"'), ("fault_code", '"P0420"')]
        if "http" in self.args.protos:
            static += [("compass", "compass=north"), ("fault_code", "dtc=P0420")]
        if self.args.numbered:
            static = []
        for t, v in static:
            self._manifest({"kind": "decoy", "type": t, "value": v})
        if self.manifest:
            self._manifest({"kind": "meta", "generator": "tools/vehicle_sim.py",
                            "seed": self.args.seed, "target": self.args.target,
                            "split": self.args.split, "started": iso_now()})

    def record(self, msg: Msg, proto: str, dst: str, flow: str, base: int) -> None:
        self.stats["msgs"][proto] += 1
        self.stats["bytes"][proto] += len(msg)
        for c in msg.canaries:
            self.stats["canaries"][c["type"]] += 1
            entry = {"kind": "canary", "type": c["type"], "secret": c["secret"], "proto": proto}
            if c["keep"]:
                entry["keep"] = c["keep"]
            if c["policy_min"] != "lenient":
                entry["policy_min"] = c["policy_min"]
            if flow:                       # TCP: exact position in the stream
                entry["flow"] = flow
                entry["offset"] = base + c["start"]
                self._manifest(entry)
            else:                          # UDP: the secret is enough
                key = (c["type"], c["secret"])
                if key not in self.seen_secrets:
                    self.seen_secrets.add(key)
                    self._manifest(entry)
        for d in self.factory.decoy_samples:
            self._manifest(d)
        self.factory.decoy_samples.clear()
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in msg.buf[:RAW_TEXT_MAX])
        # The canaries in view go with the message, so the dashboard can run
        # the same per-character check as check_leaks.py on the stored copy
        # (masks keep the length, so offsets line up). Their values are
        # already in `text`; this adds positions and policy, nothing new.
        canaries = [{"type": c["type"], "start": c["start"], "secret": c["secret"],
                     "keep": c["keep"] or [], "policy_min": c["policy_min"]}
                    for c in msg.canaries if c["start"] + len(c["secret"]) <= RAW_TEXT_MAX]
        with self.raw_lock:
            self.raw.append({"t": round(time.time(), 3), "proto": proto, "dst": dst,
                             "len": len(msg), "text": text, "canaries": canaries})

    # -- protocol senders
    def _mqtt_hello(self, link: TcpLink, v: Vehicle) -> None:
        msg = self.factory.mqtt_connect(v)
        try:
            link.sock.sendall(bytes(msg.buf))
        except OSError as exc:
            link.drop(str(exc))
            return
        link.sent += len(msg)
        self.record(msg, "MQTT", f"{link.host}:{link.port}", link.flow, 0)

    def split_point(self, msg: Msg) -> Optional[int]:
        """Random cut from a few bytes before a canary (inside its key) to its end."""
        if not self.args.split or not msg.canaries:
            return None
        c = self.rng.choice(msg.canaries)
        lo = max(1, c["start"] - 6)
        hi = min(len(msg) - 1, c["start"] + len(c["secret"]))
        return self.rng.randint(lo, hi) if hi >= lo else None

    def send_mqtt(self, v: Vehicle, link: TcpLink) -> None:
        if self.rng.random() < 0.15 and not self.args.split:      # 3 PUBLISH in one send
            msg = Msg("MQTT")
            for _ in range(3):
                msg.extend(self.factory.mqtt_publish(v))
        else:
            msg = self.factory.mqtt_publish(v)
        if not link.send(msg, self.split_point(msg)):
            self.stats["failed"]["MQTT"] += 1

    def send_http(self, v: Vehicle, kind: int) -> None:
        msg = self.factory.http(v, kind)
        if not self.http.send(msg, self.split_point(msg)):
            self.stats["failed"]["HTTP"] += 1

    def send_udp(self, v: Vehicle) -> None:
        msg = self.factory.udp(v)
        try:
            self.udp.sendto(bytes(msg.buf), (self.args.target, self.args.udp_port))
        except OSError as exc:
            self.stats["failed"]["UDP"] += 1
            self.note(f"UDP: send failed ({exc})")
            return
        self.record(msg, "UDP", f"{self.args.target}:{self.args.udp_port}", "", 0)

    # -- main loops
    def run_numbered(self) -> None:
        n = self.args.numbered
        period = 1.0 / self.args.rate if self.args.rate > 0 else 0
        t_next = time.monotonic()
        pad = "x" * max(0, self.args.pad)
        for i in range(n):
            if self.stop:
                break
            payload = (f'{{"pg_seq":{i},"of":{n},"speed_kph":87.4,"pad":"{pad}"}}').encode()
            try:
                self.udp.sendto(payload, (self.args.target, self.args.udp_port))
                self.stats["msgs"]["UDP"] += 1
                self.stats["bytes"]["UDP"] += len(payload)
            except OSError as exc:
                self.stats["failed"]["UDP"] += 1
                self.note(f"UDP: send failed ({exc})")
            if period:
                t_next += period
                delay = t_next - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        print(f"[sim] numbered: sent {self.stats['msgs']['UDP']} of {n} UDP packets "
              f"(pg_seq 0..{n - 1}) to {self.args.target}:{self.args.udp_port}")

    def run(self) -> None:
        a = self.args
        protos = [p for p in ("mqtt", "http", "udp") if p in a.protos]
        period = 1.0 / a.rate if a.rate > 0 else 0
        start = t_next = time.monotonic()
        last_status = start
        i = 0
        while not self.stop:
            if a.count and i >= a.count:
                break
            if a.duration and time.monotonic() - start >= a.duration:
                break
            v_index = i % len(self.fleet)
            v = self.fleet[v_index]
            proto = protos[(i // len(self.fleet)) % len(protos)]
            if proto == "mqtt":
                self.send_mqtt(v, self.mqtt[v_index])
            elif proto == "http":
                self.send_http(v, (i // (len(self.fleet) * len(protos))) % 5)
            else:
                self.send_udp(v)
            i += 1
            now = time.monotonic()
            if not a.quiet and now - last_status >= 5:
                last_status = now
                print(f"[sim] {now - start:6.1f} s  " + self.counts_line(), file=sys.stderr)
            if period:
                t_next += period
                delay = t_next - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                elif delay < -1:
                    t_next = time.monotonic()        # fell behind: do not burst

    def counts_line(self) -> str:
        m = self.stats["msgs"]
        return (f"sent MQTT {m['MQTT']}  HTTP {m['HTTP']}  UDP {m['UDP']}  "
                f"canaries {sum(self.stats['canaries'].values())}")

    def summary(self) -> None:
        s = self.stats
        print("[sim] ===== summary =====")
        for proto in ("MQTT", "HTTP", "UDP"):
            print(f"[sim] {proto:<5} sent {s['msgs'][proto]:7d} msgs {s['bytes'][proto]:10d} B"
                  f"  failed {s['failed'][proto]:5d}  connects {s['connects'][proto]:4d}"
                  f"  drops {s['drops'][proto]:4d}")
        if s["split_sends"]:
            print(f"[sim] split sends (2 TCP segments): {s['split_sends']}")
        if s["canaries"]:
            print("[sim] canaries injected: " + ", ".join(
                f"{k} {v}" for k, v in sorted(s["canaries"].items())))
        if self.manifest:
            self.manifest.close()
            print(f"[sim] manifest: {self.args.manifest}")
            print(f"[sim] check:    python3 tools/check_leaks.py --manifest "
                  f"{self.args.manifest} <stored pcaps>")

    # -- GET /raw
    def start_raw_server(self) -> Optional[ThreadingHTTPServer]:
        sim = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, code: int, body: bytes, ctype: str = "application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):          # CORS pre-flight
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "*")
                self.end_headers()

            def do_GET(self):
                if self.path.split("?")[0] != "/raw":
                    self._send(404, b'{"error":"not found"}')
                    return
                with sim.raw_lock:
                    items = list(sim.raw)
                self._send(200, json.dumps({"items": items}).encode())

            def log_message(self, *args):
                pass

        try:
            server = ThreadingHTTPServer((self.args.raw_bind, self.args.raw_port), Handler)
        except OSError as exc:
            print(f"[sim] raw view disabled: cannot bind {self.args.raw_bind}:"
                  f"{self.args.raw_port} ({exc})", file=sys.stderr)
            return None
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        if not self.args.quiet:
            print(f"[sim] raw view: http://{self.args.raw_bind}:{self.args.raw_port}/raw",
                  file=sys.stderr)
        return server


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Northwind Test Fleet traffic simulator "
                                "for PrivGate (MQTT / HTTP / UDP with canaries + decoys).")
    p.add_argument("--target", default="10.0.0.1", help="sink address (default 10.0.0.1)")
    p.add_argument("--mqtt-port", type=int, default=1883)
    p.add_argument("--http-port", type=int, default=8080)
    p.add_argument("--udp-port", type=int, default=5555)
    p.add_argument("--rate", type=float, default=10.0, help="messages per second (0 = max)")
    p.add_argument("--duration", type=float, default=0, help="stop after SEC seconds")
    p.add_argument("--count", type=int, default=0, help="stop after N messages")
    p.add_argument("--vehicles", type=int, default=4)
    p.add_argument("--protos", default="mqtt,http,udp",
                   help="comma list of mqtt,http,udp (default all)")
    p.add_argument("--ai-rate", type=float, default=0.3,
                   help="share of telemetry messages with an unknown-key secret")
    p.add_argument("--manifest", metavar="FILE.jsonl", help="write canaries + decoys")
    p.add_argument("--split", action="store_true",
                   help="send every TCP message as 2 segments cut inside a canary")
    p.add_argument("--numbered", type=int, metavar="N", default=0,
                   help="AT-2: only send N UDP packets carrying \"pg_seq\":K, then stop")
    p.add_argument("--pad", type=int, default=200, help="--numbered padding bytes")
    p.add_argument("--raw-port", type=int, default=8090)
    p.add_argument("--raw-bind", default="0.0.0.0")
    p.add_argument("--no-raw", action="store_true", help="do not serve GET /raw")
    p.add_argument("--seed", type=int, default=int(time.time()) & 0xFFFF)
    p.add_argument("-q", "--quiet", action="store_true")
    args = p.parse_args(argv)
    args.protos = {x.strip().lower() for x in args.protos.split(",") if x.strip()}
    if not args.protos <= {"mqtt", "http", "udp"} or not args.protos:
        p.error("--protos: choose from mqtt,http,udp")
    if not (args.duration or args.count or args.numbered):
        args.duration = 60.0
    args.vehicles = max(1, args.vehicles)
    return args


def main(argv=None) -> int:
    args = parse_args(argv)
    sim = Simulator(args)
    server = None if args.no_raw else sim.start_raw_server()

    def on_signal(signum, frame):
        sim.stop = True
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    if not args.quiet:
        print(f"[sim] Northwind Test Fleet: {len(sim.fleet)} vehicles -> {args.target} "
              f"(MQTT {args.mqtt_port}, HTTP {args.http_port}, UDP {args.udp_port}), "
              f"rate {args.rate}/s, seed {args.seed}{', split mode' if args.split else ''}",
              file=sys.stderr)
    try:
        if args.numbered:
            sim.run_numbered()
        else:
            sim.run()
    finally:
        for link in sim.mqtt + [sim.http]:
            if link.sock is not None:
                try:
                    link.sock.close()
                except OSError:
                    pass
        sim.summary()
        if server is not None:
            server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())

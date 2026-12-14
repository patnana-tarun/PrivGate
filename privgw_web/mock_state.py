#!/usr/bin/env python3
"""
mock_state.py - UI MOCK for the PrivGate dashboard (python3 standard library).
----------------------------------------------------------------------------
!! Every number and message this script produces is FAKE. It exists so the
!! dashboard can be developed and screenshotted without the gateway, the Pi
!! or the simulator. Nothing it prints is a PrivGate result.

What it does:
  * every 250 ms writes  DIR/stats, DIR/recent, DIR/policy  in the formats of
    docs/INTERFACES.md (temp file + rename, like privgw --state-dir), with
    "mock": true in stats so the page shows a "UI MOCK" banner;
  * reacts to DIR/policy changes (e.g. POST /api/policy through privgw-web):
    the next masked messages follow the new policy;
  * serves a fake simulator raw view on  http://BIND:RAW_PORT/raw  (CORS *),
    JSON {"items":[{"t","proto","src","dst","len","text","secrets"}]};
  * optionally fakes a supervisor restart every N seconds (--restart-every),
    so the restart flash can be seen.

All data is invented: fleet "Northwind Test Fleet", VIN maker codes ZQX/PGV,
example.com addresses, test-only card numbers, made-up passwords.

Usage:
  python3 privgw_web/mock_state.py [--dir /tmp/privgw] [--raw-port 8090]
                                   [--bind 127.0.0.1] [--restart-every 0]
  then: build/host/privgw-web --dev /tmp/privgw --raw-url http://127.0.0.1:8090/raw
On exit (Ctrl+C) it removes DIR/stats and DIR/recent, so the dashboard shows
"gateway down" as it would after the real gateway stops.
----------------------------------------------------------------------------
"""
import argparse
import http.server
import json
import os
import random
import re
import signal
import socketserver
import sys
import threading
import time

POLICIES = ("lenient", "standard", "strict")
MASK_TYPES = ("password", "token", "email", "phone", "card", "vin", "gps", "id", "ai")
SIM = "10.0.0.2"
PI = "10.0.0.1"

VINS = ["ZQX4F2A71KB019283", "PGV8C3D52LN447102", "ZQX9H7E14MP660358", "PGV2B6K93RS118274"]
DRIVERS = ["driver.k@example.com", "bench.ops@example.com", "tester07@example.com"]
PHONES = ["+1-555-0142", "+1-555-0177", "+44-20-7946-0958"]
AI_KEYS = ["diag_blob", "x_session_seed", "cfg_nonce", "svc_k", "ota_sig", "hu_pairing"]
ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def rand_token(n):
    """Random fake secret of n characters."""
    return "".join(random.choice(ALPHA) for _ in range(n))


def stars(n):
    """Same-length mask."""
    return "*" * n


def mask_gps(value, policy):
    """Mask a coordinate string the way the policy says (same length)."""
    if policy == "strict":
        return stars(len(value))
    keep = 3 if policy == "lenient" else 2
    if "." not in value:
        return value
    head, tail = value.split(".", 1)
    return head + "." + tail[:keep] + stars(max(0, len(tail) - keep))


def mask_vin(vin, policy):
    """Keep the maker code (lenient/standard) or mask all (strict)."""
    return stars(len(vin)) if policy == "strict" else vin[:3] + stars(len(vin) - 3)


class Message:
    """One fake message: raw text, the secrets in it, and a masker."""

    def __init__(self, proto, sport, dport, parts):
        # parts: list of (text, kind) where kind None = plain, else mask type
        self.proto = proto
        self.src = "%s:%d" % (SIM, sport)
        self.dst = "%s:%d" % (PI, dport)
        self.parts = parts
        self.t = time.time()

    def raw(self):
        return "".join(text for text, _ in self.parts)

    def secrets(self):
        return [text for text, kind in self.parts if kind]

    def canaries(self):
        """Secrets with offsets, kept ranges and lowest masking policy, in
        the format vehicle_sim.py serves on /raw."""
        out, pos = [], 0
        for text, kind in self.parts:
            if kind:
                keep = []
                if kind == "vin":
                    keep = [[0, 3]]
                elif kind == "gps" and "." in text:
                    keep = [[0, text.index(".") + 4]]
                elif kind == "card":
                    keep = [[len(text) - 4, len(text)]]
                out.append({"type": kind, "start": pos, "secret": text, "keep": keep,
                            "policy_min": "standard" if kind == "ai" else "lenient"})
            pos += len(text)
        return out

    def clean(self, policy, counts):
        """Masked text + number of masks + AI masks; updates counts."""
        out, masks, ai = [], 0, 0
        for text, kind in self.parts:
            if not kind:
                out.append(text)
                continue
            if kind == "gps":
                out.append(mask_gps(text, policy))
            elif kind == "vin":
                out.append(mask_vin(text, policy))
            elif kind == "card":
                digits = text.replace(" ", "")
                out.append(re.sub(r"\d", "*", text[:-4]) + text[-4:] if len(digits) > 4 else text)
            elif kind == "ai":
                if policy == "lenient":
                    out.append(text)            # flagged only
                    counts["ai_flagged"] += 1
                    ai += 1
                    continue
                out.append(stars(len(text)))
                ai += 1
            else:
                out.append(stars(len(text)))
            masks += 1
            counts["masked"][kind] += 1
        return "".join(out), masks, ai


def make_message():
    """A random fake bench message."""
    vin = random.choice(VINS)
    lat = "%.6f" % (48.137154 + random.uniform(-0.02, 0.02))
    lon = "%.6f" % (11.576124 + random.uniform(-0.02, 0.02))
    kind = random.choices(["mqtt", "login", "bearer", "udp", "ai", "pay", "connect"],
                          [30, 10, 10, 25, 12, 5, 8])[0]
    if kind == "mqtt":
        return Message("MQTT", random.randint(40000, 60000), 1883, [
            ("..0.fleet/northwind/", None), (vin, "vin"), ('/telemetry{"vin":"', None), (vin, "vin"),
            ('","lat":', None), (lat, "gps"), (',"lon":', None), (lon, "gps"),
            (',"speed_kph":%.1f,"coolant_c":%d,"dtc":["P0420"]}' % (random.uniform(40, 120),
                                                                     random.randint(85, 96)), None)])
    if kind == "connect":
        return Message("MQTT", random.randint(40000, 60000), 1883, [
            ("...MQTT.....<..bench-tcu-0%d..tester0%d.." % (random.randint(1, 9), random.randint(1, 9)), None),
            ("Fk7-" + rand_token(8), "password")])
    if kind == "login":
        return Message("HTTP", random.randint(40000, 60000), 8080, [
            ("POST /api/v1/login HTTP/1.1..Host: backend.example.com..Content-Type: application/json"
             '....{"user":"', None), (random.choice(DRIVERS), "email"),
            ('","password":"', None), ("Tr3e-" + rand_token(7), "password"), ('"}', None)])
    if kind == "bearer":
        return Message("HTTP", random.randint(40000, 60000), 8080, [
            ("GET /api/v1/trips?vin=", None), (vin, "vin"),
            (" HTTP/1.1..Host: backend.example.com..Authorization: Bearer ", None),
            ("FAKE." + rand_token(24), "token"), ("..Accept: */*", None)])
    if kind == "udp":
        return Message("UDP", random.randint(40000, 60000), 5555, [
            ('{"seq":%d,"fleet":"Northwind Test Fleet","gps":"' % random.randint(1000, 99999), None),
            (lat, "gps"), (",", None), (lon, "gps"),
            ('","odo_km":%.1f,"rpm":%d,"driver_phone":"' % (random.uniform(10000, 30000),
                                                            random.randint(800, 4200)), None),
            (random.choice(PHONES), "phone"), ('","driver_id":"', None),
            ("DRV-%05d" % random.randint(0, 99999), "id"), ('"}', None)])
    if kind == "ai":
        return Message("UDP", random.randint(40000, 60000), 5555, [
            ('{"ecu":"tcu","fw":"4.2.%d","%s":"' % (random.randint(0, 9), random.choice(AI_KEYS)), None),
            (rand_token(random.choice([24, 32, 40])), "ai"),
            ('","temp_c":%.1f}' % random.uniform(30, 60), None)])
    return Message("HTTP", random.randint(40000, 60000), 8080, [
        ('POST /api/v1/charge HTTP/1.1....{"station":"NW-07","card":"', None),
        ("4111 1111 1111 %04d" % random.randint(0, 9999), "card"), ('","kwh":%.1f}' % random.uniform(5, 60), None)])


class MockGateway:
    """Fake gateway state, ticked every 250 ms."""

    def __init__(self, directory, restart_every, can=False):
        self.dir = directory
        self.restart_every = restart_every
        self.can = can
        self.can_counts = {"frames": 0, "ids_seen": 0, "ext": 0, "fd": 0, "rtr": 0,
                           "isotp_msgs": 0, "isotp_errors": 0, "j1939_tp": 0,
                           "masked_bytes": 0, "unknown_wiped": 0, "malformed": 0,
                           "error_frames": 0, "kinds": {"raw": 0, "isotp": 0, "j1939": 0},
                           "listen_only": 1}
        self.lock = threading.Lock()
        self.start = time.time()
        self.policy = "standard"
        self.restarts = 0
        self.pid = 4242
        self.raw_items = []
        self.recent = []
        self.ai_catches = []
        self.counts = {"masked": {t: 0 for t in MASK_TYPES}, "ai_flagged": 0}
        self.pkts = 0
        self.bytes = 0
        self.ml_scored = 0
        self.rejects = {"l2": 0, "l3": 0, "l4": 0, "decode": 0, "trunc": 0}
        self.wiped = 0
        self.files_written = 0
        self.file_bytes = 0
        self.last_restart = time.time()
        self.p99_base = 42.0

    def path(self, name):
        return os.path.join(self.dir, name)

    def write_atomic(self, name, text):
        tmp = self.path("." + name + ".mock.tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, self.path(name))

    def read_policy(self):
        """Adopt a policy written by privgw-web; repair an invalid file."""
        try:
            with open(self.path("policy"), encoding="utf-8") as handle:
                name = handle.read().strip().lower()
        except OSError:
            name = ""
        if name in POLICIES:
            if name != self.policy:
                print("[mock] policy -> %s" % name, flush=True)
            self.policy = name
        else:
            self.write_atomic("policy", self.policy + "\n")

    def tick(self):
        with self.lock:
            self.read_policy()
            now = time.time()
            if self.restart_every > 0 and now - self.last_restart >= self.restart_every:
                self.last_restart = now
                self.restarts += 1
                self.pid += random.randint(3, 40)
                self.start = now
                print("[mock] fake supervisor restart #%d" % self.restarts, flush=True)
            new_pkts = random.randint(90, 130)            # ~400 pkt/s
            self.pkts += new_pkts
            self.bytes += new_pkts * random.randint(380, 720)
            self.ml_scored += new_pkts * 3
            if random.random() < 0.05:
                key = random.choice(list(self.rejects))
                self.rejects[key] += 1
                self.wiped += 1
            for _ in range(1 if random.random() < 0.4 and not self.can else 0):   # ~1.6 messages/s
                msg = make_message()
                raw = msg.raw()
                text, masks, ai = msg.clean(self.policy, self.counts)
                self.raw_items.append({"t": round(msg.t, 3), "proto": msg.proto, "src": msg.src,
                                       "dst": msg.dst, "len": len(raw) + 54, "text": raw[:240],
                                       "secrets": msg.secrets(),
                                       "canaries": [c for c in msg.canaries()
                                                    if c["start"] + len(c["secret"]) <= 240]})
                self.recent.append({"t": round(msg.t, 3), "proto": msg.proto, "src": msg.src,
                                    "dst": msg.dst, "len": len(raw) + 54, "masks": masks, "ai": ai,
                                    "policy": self.policy, "text": text[:240]})
                for text_part, kind in msg.parts:
                    if kind == "ai":
                        self.ai_catches.append({"t": round(msg.t, 3),
                                                "key": re.findall(r'"(\w+)":"$', raw[:raw.index(text_part)])[-1],
                                                "len": len(text_part),
                                                "score": round(random.uniform(0.81, 0.99), 2),
                                                "masked": 0 if self.policy == "lenient" else 1})
            if self.can:
                self.can_tick(now, new_pkts)
            # background volume so the counters look like a bench, not 2 msg/s
            for kind, rate in (("vin", 6), ("gps", 12), ("password", 1), ("token", 2), ("email", 1)):
                self.counts["masked"][kind] += random.randint(0, rate)
            self.raw_items = self.raw_items[-20:]
            self.recent = self.recent[-20:]
            self.ai_catches = self.ai_catches[-20:]
            self.file_bytes += new_pkts * 600
            if self.file_bytes > 8 * 1024 * 1024:
                self.file_bytes = 0
                self.files_written += 1
            p99 = self.p99_base + random.uniform(-4, 6) + (25 if random.random() < 0.02 else 0)
            masked = dict(self.counts["masked"])
            stats = {
                "t": int(now), "uptime_s": int(now - self.start), "pid": self.pid, "mode": "live",
                "iface": "mcp2515:0" if self.can else "genet0", "pkts": self.pkts, "bytes": self.bytes,
                "link": "can" if self.can else "ethernet",
                "drops_bpf": 0, "drops_ring": 0, "rejects": dict(self.rejects),
                "masked": masked, "masked_total": sum(masked.values()),
                "ai_flagged": self.counts["ai_flagged"], "ml_scored": self.ml_scored,
                "wiped": self.wiped, "tls_dropped": 0,
                "lat_us": {"p50": round(17.5 + random.uniform(-1.5, 1.5), 1), "p99": round(p99, 1),
                           "max": round(p99 + random.uniform(20, 70), 1), "n": self.pkts},
                "ml_ns": {"p50": random.randint(780, 900), "p99": random.randint(1900, 2300),
                          "max": random.randint(5000, 9000), "n": self.ml_scored},
                "files": {"written": self.files_written, "bytes": self.files_written * 8388608 + self.file_bytes,
                          "current": time.strftime("privgw-%Y%m%d-%H%M%S", time.localtime(self.start))
                          + "-%04d.pcap.part" % (self.files_written + 1)},
                "restarts": self.restarts, "policy": self.policy,
                "model": "logreg-v1 (33 features)", "mock": True,
            }
            if self.can:
                stats["can"] = json.loads(json.dumps(self.can_counts))
            self.write_atomic("stats", json.dumps(stats, separators=(",", ":")) + "\n")
            self.write_atomic("recent", json.dumps({"items": self.recent, "ai_catches": self.ai_catches},
                                                   separators=(",", ":")) + "\n")

    def can_tick(self, now, frames):
        """--can: CAN counters and a few masked frames as privgw --can shows them."""
        c = self.can_counts
        c["frames"] += frames
        c["ids_seen"] = 14
        c["kinds"]["raw"] += frames * 6 // 10
        c["kinds"]["j1939"] += frames * 3 // 10
        c["kinds"]["isotp"] += frames - frames * 9 // 10
        c["ext"] += frames * 3 // 10
        c["isotp_msgs"] += random.randint(0, 2)
        c["j1939_tp"] += 1 if random.random() < 0.1 else 0
        c["masked_bytes"] += random.randint(20, 60)
        c["unknown_wiped"] += frames // 10 if self.policy == "strict" else 0
        if random.random() < 0.3:
            vin_tail = "*" * 7 if self.policy != "lenient" else "CD3E456"
            samples = [
                ("ISO-TP", 0x7E8, "21" + "".join("%02X" % ord(ch) for ch in vin_tail), "!" + vin_tail),
                ("CAN", 0x3E8, "806EB01C2C9DE606", "..........."[:8]),
                ("CAN", 0x5A0, "2A2A2A2A2A2A2A2A", "********"),
                ("J1939", 0x18FEF328, "202CE69D0C3A6083", " ,...:`."),
            ]
            proto, ident, hexdata, text = random.choice(samples)
            label = "0x%08X" % ident if ident > 0x7FF else "0x%03X" % ident
            hexs = " ".join(hexdata[i:i + 2] for i in range(0, len(hexdata), 2))
            self.recent.append({"t": round(now, 3), "proto": proto, "src": label, "dst": label,
                                "len": 16, "masks": text.count("*") and 1, "ai": 0,
                                "text": "%s |%s|" % (hexs, text)})

    def raw_json(self):
        with self.lock:
            return json.dumps({"mock": True, "items": self.raw_items}, separators=(",", ":")).encode()

    def remove_files(self):
        for name in ("stats", "recent"):
            try:
                os.remove(self.path(name))
            except OSError:
                pass


def make_handler(gateway):
    class RawHandler(http.server.BaseHTTPRequestHandler):
        """GET /raw (fake simulator view) with CORS *."""

        def cors(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Cache-Control", "no-store")

        def do_OPTIONS(self):
            self.send_response(204)
            self.cors()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            if self.path.split("?")[0] != "/raw":
                self.send_response(404)
                self.cors()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = gateway.raw_json()
            self.send_response(200)
            self.cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            pass

    return RawHandler


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="UI MOCK for the PrivGate dashboard (fake numbers).")
    parser.add_argument("--dir", default="/tmp/privgw", help="state folder (default /tmp/privgw)")
    parser.add_argument("--raw-port", type=int, default=8090, help="fake /raw port (default 8090, 0 = off)")
    parser.add_argument("--bind", default="127.0.0.1", help="fake /raw bind address (default 127.0.0.1)")
    parser.add_argument("--restart-every", type=float, default=0,
                        help="fake a supervisor restart every N seconds (default 0 = never)")
    parser.add_argument("--seed", type=int, default=None, help="random seed")
    parser.add_argument("--can", action="store_true",
                        help="look like privgw --can (link can, CAN card, CAN frames in the tape)")
    args = parser.parse_args()
    if args.seed is not None:
        random.seed(args.seed)
    os.makedirs(args.dir, exist_ok=True)
    gateway = MockGateway(args.dir, args.restart_every, can=args.can)
    if not os.path.exists(gateway.path("policy")):
        gateway.write_atomic("policy", "standard\n")

    server = None
    if args.raw_port:
        server = ThreadingServer((args.bind, args.raw_port), make_handler(gateway))
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("[mock] UI MOCK - fake data, not results. state dir %s, raw %s" %
          (args.dir, "http://%s:%d/raw" % (args.bind, args.raw_port) if server else "off"), flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        try:
            gateway.tick()
        except OSError as error:
            print("[mock] write failed: %s" % error, file=sys.stderr, flush=True)
        stop.wait(0.25)
    gateway.remove_files()
    if server:
        server.shutdown()
    print("[mock] stopped", flush=True)


if __name__ == "__main__":
    main()

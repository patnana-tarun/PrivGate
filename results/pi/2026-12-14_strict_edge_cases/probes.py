#!/usr/bin/env python3
"""Edge-case probes against PrivGate on the Pi (policy strict).

Each probe sends one secret in a form the rules-level red team (results/redteam.md)
did not reach: network-level shapes (IP fragments, IPv6, ICMP, DNS, odd ports,
ignored ports), encodings (gzip, base64, UTF-16, msgpack), and values spanning
many segments. Writes probes.json: per probe the bytes whose presence in the
stored pcaps means the secret is recoverable.
Usage: python3 -I probes.py OUT.json
"""
import base64, gzip, json, os, random, socket, string, struct, subprocess, sys, time

PI, PI6 = "10.0.0.1", "fe80::2ecf:67ff:fe34:1d9b%enp12s0"
rng = random.Random(4242)
probes = []


def secret(tag):
    return "Edg" + tag + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(14))


def record(pid, desc, transport, needles, note=""):
    probes.append({"id": pid, "desc": desc, "transport": transport, "note": note,
                   "needles": [n.hex() for n in needles]})


def tcp_send(port, data, pause=0.05):
    s = socket.create_connection((PI, port), timeout=3)
    for chunk in data if isinstance(data, list) else [data]:
        s.sendall(chunk)
        time.sleep(pause)
    time.sleep(0.2)
    s.close()


def http(path, headers, body=b"", method="POST"):
    head = f"{method} {path} HTTP/1.1\r\nHost: fleet.example.com:8080\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in headers.items())
    if body:
        head += f"Content-Length: {len(body)}\r\n"
    return head.encode() + b"\r\n" + body


def mqtt_varint(n):
    out = b""
    while True:
        b, n = n % 128, n // 128
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def mqtt_connect(client, level=4, props=b""):
    var = b"\x00\x04MQTT" + bytes([level, 0x02]) + b"\x00\x3c"
    if level == 5:
        var += mqtt_varint(len(props)) + props
    var += len(client).to_bytes(2, "big") + client.encode()
    return b"\x10" + mqtt_varint(len(var)) + var


def mqtt_publish(topic, payload, level=4, props=b""):
    var = len(topic).to_bytes(2, "big") + topic.encode()
    if level == 5:
        var += mqtt_varint(len(props)) + props
    var += payload
    return b"\x30" + mqtt_varint(len(var)) + var


# ---------------------------------------------------------------- HTTP 8080
s = secret("gz")
blob = gzip.compress(json.dumps({"vehicle": "demo", "password": s}).encode())
tcp_send(8080, http("/api/v1/upload", {"Content-Type": "application/json", "Content-Encoding": "gzip"}, blob))
record("H1", "gzip-compressed JSON body with \"password\"", "HTTP 8080", [blob, s.encode()],
       "compressed bytes unchanged = secret recoverable with gunzip")

s = secret("b64")
inner = base64.b64encode(json.dumps({"password": s}).encode()).decode()
tcp_send(8080, http("/api/v1/blob", {"Content-Type": "application/json"}, json.dumps({"data": inner}).encode()))
record("H2", "base64-encoded JSON (with \"password\") as a JSON string value", "HTTP 8080", [inner.encode(), s.encode()])

s = "Edglong" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(6000))
body = json.dumps({"token": s}).encode()
tcp_send(8080, http("/api/v1/session", {"Content-Type": "application/json"}, body))
record("H3", "6,000-char token value spanning ~5 TCP segments", "HTTP 8080",
       [s[i:i + 40].encode() for i in range(0, 6000, 1000)], "any 40-char slice found = part leaked")

s = secret("xml")
tcp_send(8080, http("/api/v1/legacy", {"Content-Type": "application/xml"},
                    f"<login><user>fleet</user><password>{s}</password></login>".encode()))
record("H4", "XML element <password>...</password>", "HTTP 8080", [s.encode()])

s = secret("u16")
body = json.dumps({"password": s}).encode("utf-16-le")
tcp_send(8080, http("/api/v1/u16", {"Content-Type": "application/json; charset=utf-16le"}, body))
record("H5", "UTF-16LE JSON body with \"password\"", "HTTP 8080", [s.encode("utf-16-le")])

s1, s2, s3 = secret("de"), secret("es"), secret("fr")
tcp_send(8080, http("/api/v1/i18n", {"Content-Type": "application/json"},
                    json.dumps({"passwort": s1, "contrasena": s2, "mot_de_passe": s3}).encode()))
record("H6a", "German key \"passwort\"", "HTTP 8080", [s1.encode()])
record("H6b", "Spanish key \"contrasena\"", "HTTP 8080", [s2.encode()])
record("H6c", "French key \"mot_de_passe\"", "HTTP 8080", [s3.encode()])

s = secret("ref")
tcp_send(8080, http("/api/v1/x", {"Referer": f"https://portal.example.com/reset?password={s}&u=1"}, method="GET"))
record("H7", "password in a Referer header URL query", "HTTP 8080", [s.encode()])

s = secret("hdr")
tcp_send(8080, http("/api/v1/x", {"X-Password": s, "X-Driver-Email": "driver.edge7@example.com"}, method="GET"))
record("H8a", "custom header X-Password", "HTTP 8080", [s.encode()])
record("H8b", "e-mail in custom header X-Driver-Email", "HTTP 8080", [b"driver.edge7"])

tcp_send(8080, http("/api/v1/x", {"Content-Type": "application/json"},
                    b'{"email":"edge.uesc\\u0040example.com","note":"x"}'))
record("H9", "e-mail with \\u0040 escape for @ in a JSON value", "HTTP 8080", [b"edge.uesc"])

tcp_send(8080, http("/api/v1/pos", {"Content-Type": "application/json"},
                    b'{"lat_e7":481371543,"lon_e7":115761249,"coords":[48.137154,11.576124],"lat":"52.520008"}'))
record("H10a", "GPS as integer 1e-7 degrees (lat_e7/lon_e7)", "HTTP 8080", [b"481371543", b"115761249"])
record("H10b", "GPS as a JSON array [lat, lon] under \"coords\"", "HTTP 8080", [b"48.137154", b"11.576124"])
record("H10c", "GPS as a JSON string \"lat\":\"52.520008\"", "HTTP 8080", [b"52.520008"])

s = secret("conf")
tcp_send(1883, http("/api/v1/login", {"Content-Type": "application/x-www-form-urlencoded"},
                    f"user=fleet&password={s}".encode()))
record("P1", "HTTP request sent to the MQTT port 1883 (protocol confusion)", "TCP 1883", [s.encode()])

# ---------------------------------------------------------------- MQTT 1883
s = secret("mb64")
payload = base64.b64encode(json.dumps({"password": s, "vin": "1HGCM82633A004352"}).encode())
tcp_send(1883, mqtt_connect("edge-m1") + mqtt_publish("fleet/edge/raw", payload))
record("M1", "MQTT payload = base64 of JSON with password + VIN", "MQTT 1883", [payload, s.encode()])

s = secret("mq5")
props = b"\x26" + (4).to_bytes(2, "big") + b"auth" + len(s).to_bytes(2, "big") + s.encode()
tcp_send(1883, mqtt_connect("edge-m2", 5) + mqtt_publish("fleet/edge/v5", b'{"speed_kph":50}', 5, props))
record("M2", "MQTT 5 user property auth=<secret>", "MQTT 1883", [s.encode()])

s = secret("mpk")
mp = b"\x82\xa8password" + bytes([0xa0 | len(s)]) + s.encode() + b"\xa5speed\x32"
tcp_send(1883, mqtt_connect("edge-m3") + mqtt_publish("fleet/edge/msgpack", mp))
record("M3", "MQTT payload in MessagePack with a \"password\" key", "MQTT 1883", [s.encode()])

# ---------------------------------------------------------------- UDP / IP
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.IPPROTO_IP, 10, 0)          # IP_MTU_DISCOVER = IP_PMTUDISC_DONT
s1, s2 = secret("frA"), secret("frB")
dg = (json.dumps({"password": s1, "pad": "x" * 1600, "token": s2, "pad2": "y" * 1600})).encode()
u.sendto(dg, (PI, 5555))
record("U1a", "UDP datagram fragmented by IP: secret in the 1st fragment", "UDP 5555 fragmented", [s1.encode()])
record("U1b", "UDP datagram fragmented by IP: secret in a later fragment", "UDP 5555 fragmented", [s2.encode()])

s = secret("odd")
u.sendto(json.dumps({"password": s}).encode(), (PI, 9999))
record("U2", "UDP JSON to a port nothing listens on (9999)", "UDP 9999", [s.encode()])

s = secret("ign")
u.sendto(json.dumps({"password": s}).encode(), (PI, 8088))
record("U3", "UDP JSON to the ignored dashboard port 8088", "UDP 8088", [s.encode()],
       "absence is expected (ignored = not stored); listed as data loss, not leak")

qname = b"".join(bytes([len(p)]) + p for p in [b"1hgcm82633a004352", b"edge-driver", b"example", b"com"]) + b"\x00"
u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01", (PI, 53))
record("U4", "VIN as a DNS query name (UDP 53)", "DNS", [b"1hgcm82633a004352"])

s = secret("v6")
u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
addr = socket.getaddrinfo(PI6, 5555, socket.AF_INET6, socket.SOCK_DGRAM)[0][4]
u6.sendto(json.dumps({"password": s, "email": "edge.v6@example.com"}).encode(), addr)
record("U5", "IPv6 (link-local) UDP JSON with password + e-mail", "UDP 5555 IPv6", [s.encode(), b"edge.v6"])

pat = b"pw=EdgIcmp7Qz!"
subprocess.run(["ping", "-c", "2", "-s", "48", "-p", pat.hex(), PI], capture_output=True)
record("I1", "ICMP echo payload carrying 'pw=<secret>'", "ICMP", [pat[3:]])

json.dump(probes, open(sys.argv[1], "w"), indent=1)
print("sent", len(probes), "probes")

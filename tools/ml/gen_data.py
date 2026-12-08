"""
gen_data.py
----------------------------------------------------------------------------
PrivGate secret detector: synthetic (key, value, label) generator with
NAMED FAMILIES.

Every value is generated at run time from a seeded random.Random, in memory.
Nothing produced here is written into the repo. Provider-shaped values (the
"aws_shaped" family) only ever exist in memory or in ignored build folders;
their prefixes are assembled from pieces so this file itself contains no
string that matches a real provider format.

Positive families (label 1) = secrets / credentials.
Negative families (label 0) = normal vehicle-telemetry values (decoys).
HELDOUT families are never used for training; they measure whether the
model generalises to secret formats / decoys it has never seen.

Standard library only (used by make_parity.py with the system python3).
----------------------------------------------------------------------------
"""
import base64
import json
import random
import string

UP = string.ascii_uppercase
LO = string.ascii_lowercase
DG = string.digits
ALNUM = UP + LO + DG
B64 = ALNUM + "+/"
B64URL = ALNUM + "-_"
HEXL = "0123456789abcdef"
SYMS = "!@#$%^&*?_-+=.~"
WORDS = ("summer winter autumn spring dragon monkey shadow master sunshine "
         "football baseball welcome freedom liberty orange purple silver "
         "falcon tiger rocket garden castle mercury jupiter coffee pepper "
         "harbor velvet thunder river forest marble copper pixel nebula").split()
ENG = ("the vehicle speed sensor reported a normal value during the test "
       "drive brake pressure stayed within range engine temperature rose "
       "slowly after start charging session completed battery level is "
       "stable door closed window open driver seat heated route planned "
       "update available firmware check passed signal lost reconnecting "
       "tyre pressure low please inspect front left wheel at next stop").split()

# ------------------------------------------------------------------ keys ---
NEUTRAL_KEYS = ["data", "blob", "x", "v", "diag_blob", "payload", "ctx",
                "value", "field", "msg", "info", "meta", "extra", "item",
                "ref", "param", "arg", "body", "detail", "note", "attr",
                "d", "val", "content", "record", "entry"]
SECRET_KEYS = ["api_key", "apikey", "secret", "client_secret", "token",
               "access_token", "refresh_tok", "auth", "x-auth", "session",
               "sess_id", "password", "pass", "pwd", "signature", "sig",
               "credentials", "cred", "private_key", "priv", "bearer",
               "cookie", "otp_secret", "Authorization", "X-Api-Key"]
# secret-ish key names that carry harmless values in telemetry
SECRETISH_NEUTRAL = ["session_start", "auth_mode", "key_count", "token_expiry",
                     "pass_count", "private_ip", "credential_type",
                     "auth_method", "keyframe", "session_state", "sig_version",
                     "token_type", "passenger_count", "key_position"]
TELEMETRY_KEYS = ["speed_kph", "ts", "timestamp", "request_id", "heading",
                  "dtc", "host", "url", "topic", "fw_version", "state",
                  "user_agent", "color", "mac", "can_id", "odometer",
                  "trace", "path", "status", "mode", "compass", "event"]


def _s(rng, alphabet, n):
    return "".join(rng.choice(alphabet) for _ in range(n))


def _b64(raw, urlsafe=False, pad=True):
    enc = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
    s = enc.decode("ascii")
    return s if pad else s.rstrip("=")


def _rbytes(rng, n):
    return bytes(rng.getrandbits(8) for _ in range(n))


# -------------------------------------------------------- positive values ---
def pos_b64_random(rng):
    return _b64(_rbytes(rng, rng.randint(15, 48)))[: rng.randint(20, 64)] \
        if rng.random() < 0.3 else _b64(_rbytes(rng, rng.randint(15, 48)))


def pos_hex_key(rng):
    s = _s(rng, HEXL, rng.choice((32, 40, 64)))
    return s.upper() if rng.random() < 0.25 else s


def pos_urlsafe_token(rng):
    return _b64(_rbytes(rng, rng.randint(16, 36)), urlsafe=True, pad=False)


def pos_jwt(rng):
    hdr = {"alg": rng.choice(["HS256", "RS256", "ES256"]), "typ": "JWT"}
    body = {"sub": _s(rng, ALNUM, rng.randint(6, 14)),
            "iat": rng.randint(1700000000, 1800000000),
            "scope": rng.choice(["diag", "read", "ota write", "fleet"])}
    if rng.random() < 0.5:
        body["exp"] = body["iat"] + 3600
    h = _b64(json.dumps(hdr).encode(), urlsafe=True, pad=False)
    p = _b64(json.dumps(body).encode(), urlsafe=True, pad=False)
    sig = _b64(_rbytes(rng, rng.choice((32, 48, 64))), urlsafe=True, pad=False)
    return h + "." + p + "." + sig


INVENTED_PREFIXES = ["tok_", "pgk-", "key_live_", "key_test_", "svc_",
                     "dev-", "ota_", "fleet-", "bnk_", "zq_", "pgw_live_",
                     "tel-", "rk_", "acc_", "vx-"]


def pos_prefixed_key(rng):
    body = _s(rng, ALNUM if rng.random() < 0.6 else LO + DG,
              rng.randint(20, 40))
    return rng.choice(INVENTED_PREFIXES) + body


def _leet(rng, w):
    table = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
    return "".join(table[c] if c in table and rng.random() < 0.5 else c
                   for c in w)


def pos_human_password(rng):
    w = rng.choice(WORDS)
    k = rng.random()
    if k < 0.35:
        s = w.capitalize() + str(rng.randint(1970, 2030)) + rng.choice(SYMS)
    elif k < 0.6:
        s = _leet(rng, w.capitalize()) + rng.choice(SYMS) + str(rng.randint(0, 99))
    elif k < 0.8:
        w2 = rng.choice(WORDS)
        s = w.capitalize() + rng.choice(SYMS) + w2.capitalize() + str(rng.randint(1, 999))
    else:
        s = _leet(rng, w) + _leet(rng, rng.choice(WORDS)).capitalize() + \
            rng.choice(SYMS) + str(rng.randint(0, 9))
    return s if len(s) >= 8 else s + str(rng.randint(100, 999))


def pos_session_id(rng):
    k = rng.random()
    if k < 0.5:
        return _s(rng, LO + DG, rng.choice((26, 32, 40)))
    if k < 0.8:
        return _s(rng, ALNUM, rng.randint(24, 48))
    return _s(rng, UP + DG, rng.randint(24, 32))


def pos_base32_otp(rng):
    s = _s(rng, UP + "234567", rng.choice((16, 26, 32)))
    return s.lower() if rng.random() < 0.2 else s


def pos_aws_shaped(rng):
    # 20-char upper+digit access-key-id shape, or 40-char secret shape.
    if rng.random() < 0.5:
        pre = rng.choice(("AK" + "IA", "AS" + "IA"))
        return pre + _s(rng, UP + DG, 16)
    return _s(rng, ALNUM + "+/", 40)


def pos_pm_password(rng):
    # password-manager style: random printable characters
    return _s(rng, ALNUM + SYMS + "()[]{}<>;:,", rng.randint(10, 24))


# -------------------------------------------------------- negative values ---
def neg_uuid(rng):
    h = _s(rng, HEXL, 32)
    s = "-".join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))
    return s.upper() if rng.random() < 0.15 else s


def neg_iso_timestamp(rng):
    s = "%04d-%02d-%02dT%02d:%02d:%02d" % (
        rng.randint(2019, 2030), rng.randint(1, 12), rng.randint(1, 28),
        rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
    k = rng.random()
    if k < 0.3:
        s += ".%03dZ" % rng.randint(0, 999)
    elif k < 0.6:
        s += "Z"
    elif k < 0.8:
        s += "+%02d:00" % rng.randint(0, 12)
    if rng.random() < 0.15:
        s = s[:10]
    if rng.random() < 0.1:
        s = s.replace("T", " ")
    return s


def neg_number(rng):
    k = rng.random()
    if k < 0.3:
        return "%.6f" % rng.uniform(-180, 180)
    if k < 0.5:
        return str(rng.randint(10 ** 7, 10 ** 12))
    if k < 0.65:
        return "{:,}".format(rng.randint(10 ** 6, 10 ** 9))
    if k < 0.8:
        return "%.4e" % rng.uniform(-1e6, 1e6)
    return "%d.%d.%d.%d" % tuple(rng.randint(0, 255) for _ in range(4))


def neg_speed(rng):
    unit = rng.choice(["km/h", "kph", "mph", "m/s", "rpm", "kPa", "degC", "V",
                       "kWh", "Nm"])
    return "%.1f %s" % (rng.uniform(0, 250), unit) if rng.random() < 0.7 \
        else "%s=%.2f%s" % (rng.choice(["speed", "rpm", "temp"]),
                            rng.uniform(0, 300), unit)


def neg_compass(rng):
    d = rng.choice(["north", "south", "east", "west", "north-east",
                    "north-west", "south-east", "south-west"])
    k = rng.random()
    if k < 0.4:
        return d + "-bound"
    if k < 0.7:
        return "heading " + d
    return d.upper() + "_" + rng.choice(["LANE", "EXIT", "GATE", "RAMP"])


def neg_fault_codes(rng):
    codes = [rng.choice("PBCU") + "%04d" % rng.randint(0, 3999)
             for _ in range(rng.randint(2, 6))]
    return rng.choice([",", ", ", ";", " "]).join(codes)


def neg_hostname(rng):
    parts = [rng.choice(["ecu", "gw", "tcu", "adas", "bench", "hil", "rig",
                         "log", "mqtt", "fleet", "ota", "diag"])]
    parts.append(rng.choice(["brake", "front", "main", "lab", "eu", "test",
                             "west", "core", "edge", "cell"]))
    parts.append("%02d" % rng.randint(1, 40))
    h = "-".join(parts)
    return h + rng.choice([".local", ".lan", ".bench.example.com",
                           ".internal", ".corp.example.net", ""]) \
        if rng.random() < 0.8 else h + "-" + rng.choice(["primary", "backup"])


def neg_url_path(rng):
    segs = [rng.choice(["api", "v1", "v2", "telemetry", "vehicles", "status",
                        "logs", "upload", "diag", "fleet", "config", "data",
                        "var", "tmp", "usr", "share", "firmware", "can"])
            for _ in range(rng.randint(2, 5))]
    path = "/" + "/".join(segs)
    if rng.random() < 0.3:
        path += "/" + rng.choice(["latest.bin", "index.html", "dump_%d.log"
                                  % rng.randint(1, 99), "frames.pcap"])
    if rng.random() < 0.5:
        path = rng.choice(["http", "https", "mqtt", "ws"]) + "://" + \
            neg_hostname(rng) + path
    if rng.random() < 0.2:
        path += "?page=%d&limit=%d" % (rng.randint(1, 9), rng.randint(10, 99))
    return path


def neg_mqtt_topic(rng):
    vin = rng.choice(["ZQX", "PGV", "QXA"]) + "%06d" % rng.randint(0, 999999)
    segs = [rng.choice(["vehicle", "fleet", "bench", "car", "v1"]),
            vin if rng.random() < 0.5 else rng.choice(["unit7", "rig3", "demo"]),
            rng.choice(["telemetry", "status", "can", "gps", "battery", "cmd",
                        "diag", "events"])]
    if rng.random() < 0.5:
        segs.append(rng.choice(["speed", "soc", "temp", "+", "#", "raw"]))
    return "/".join(segs)


def neg_version(rng):
    v = "%d.%d.%d" % (rng.randint(0, 12), rng.randint(0, 40), rng.randint(0, 200))
    k = rng.random()
    if k < 0.3:
        v = "v" + v + rng.choice(["-rc%d" % rng.randint(1, 5), "-beta", "+build%d"
                                  % rng.randint(1, 999), ""])
    elif k < 0.6:
        v = rng.choice(["fw-", "ecu-", "boot-", "QNX-SDP-"]) + v
    elif k < 0.8:
        v = v + "." + str(rng.randint(1000, 99999))
    return v if len(v) >= 8 else v + "-stable"


def neg_enum_word(rng):
    words = ["charging", "complete", "standby", "active", "parked", "driving",
             "idle", "fault", "warning", "unlocked", "locked", "normal",
             "degraded", "sleep", "awake", "ready", "error", "manual",
             "automatic", "eco", "sport", "comfort", "pending", "running"]
    k = rng.random()
    n = rng.randint(1, 3)
    ws = [rng.choice(words) for _ in range(n)]
    if k < 0.3:
        s = "_".join(ws).upper()
    elif k < 0.55:
        s = "_".join(ws)
    elif k < 0.75:
        s = ws[0] + "".join(w.capitalize() for w in ws[1:])
    elif k < 0.9:
        s = "-".join(ws)
    else:
        s = " ".join(w.capitalize() for w in ws)
    return s if len(s) >= 8 else s + "_state"


def neg_user_agent(rng):
    k = rng.random()
    if k < 0.4:
        return ("Mozilla/5.0 (X11; Linux %s) AppleWebKit/537.36 (KHTML, like "
                "Gecko) Chrome/%d.0.%d.%d Safari/537.36"
                % (rng.choice(["x86_64", "aarch64"]), rng.randint(90, 140),
                   rng.randint(1000, 7000), rng.randint(10, 200)))
    if k < 0.7:
        return "%s/%d.%d.%d" % (rng.choice(["curl", "python-requests",
                                            "Wget", "okhttp", "paho-mqtt"]),
                                rng.randint(1, 8), rng.randint(0, 30),
                                rng.randint(0, 20))
    return "%s/%d.%d (%s; %s)" % (rng.choice(["PrivGateSim", "BenchLogger",
                                              "FleetAgent"]),
                                  rng.randint(1, 4), rng.randint(0, 9),
                                  rng.choice(["QNX 8.0", "Linux", "aarch64"]),
                                  rng.choice(["rig", "bench", "car"]))


def neg_sentence(rng):
    n = rng.randint(3, 14)
    s = " ".join(rng.choice(ENG) for _ in range(n))
    s = s.capitalize()
    if rng.random() < 0.5:
        s += rng.choice([".", "!", "?", ":", " (%d)" % rng.randint(1, 99)])
    return s if len(s) >= 8 else s + " today"


def neg_hex_color(rng):
    k = rng.random()
    if k < 0.4:
        return "#" + _s(rng, HEXL, 6) + _s(rng, HEXL, 2)
    if k < 0.7:
        return "rgb(%d,%d,%d)" % tuple(rng.randint(0, 255) for _ in range(3))
    return "#%s;#%s" % (_s(rng, HEXL, 6), _s(rng, HEXL, 6))


def neg_mac_address(rng):
    sep = rng.choice([":", "-"])
    s = sep.join(_s(rng, HEXL, 2) for _ in range(6))
    return s.upper() if rng.random() < 0.4 else s


def neg_can_id(rng):
    k = rng.random()
    if k < 0.35:
        return "0x" + _s(rng, "0123456789ABCDEF", 8)
    if k < 0.6:
        return "can0 " + _s(rng, "0123456789ABCDEF", 3) + "#" + \
            _s(rng, "0123456789ABCDEF", 2 * rng.randint(2, 8))
    if k < 0.8:
        return "%s#%s" % (_s(rng, "0123456789ABCDEF", 8),
                          _s(rng, "0123456789ABCDEF", 16))
    return " ".join(_s(rng, "0123456789ABCDEF", 2) for _ in range(8))


def neg_identifier(rng):
    """Snake/camel identifiers, file names and ECU names."""
    k = rng.random()
    parts = [rng.choice(["brake", "engine", "battery", "door", "seat",
                         "window", "lidar", "camera", "radar", "wheel",
                         "steering", "climate", "infotainment", "gateway"]),
             rng.choice(["controller", "sensor", "module", "status", "log",
                         "frame", "manager", "service", "monitor"])]
    if k < 0.3:
        return "_".join(parts) + "_v%d" % rng.randint(1, 9)
    if k < 0.5:
        return parts[0] + parts[1].capitalize() + "Service"
    if k < 0.75:
        return "%s_%s_%04d%02d%02d.%s" % (parts[0], parts[1], rng.randint(2020, 2030),
                                          rng.randint(1, 12), rng.randint(1, 28),
                                          rng.choice(["log", "bin", "pcap", "csv"]))
    return ("ECU-" + parts[0][:3].upper() + "-%02d" % rng.randint(1, 99))


def neg_device_name(rng):
    """Short hyphenated device / host / rig names: bench-07, ecu-front-2."""
    words = ["bench", "ecu", "tcu", "gw", "rig", "hil", "adas", "cam", "lidar",
             "radar", "bcm", "vcu", "obd", "dut", "node", "lab", "front",
             "rear", "left", "right", "west", "east", "main", "aux", "test",
             "sim", "cell", "edge", "core", "logger", "probe", "can"]
    parts = [rng.choice(words) for _ in range(rng.choice((1, 1, 2, 2, 3)))]
    num = rng.choice(["%02d" % rng.randint(0, 99), str(rng.randint(1, 99)),
                      "%03d" % rng.randint(0, 999),
                      str(rng.randint(1, 9)) + rng.choice("abcxyz")])
    sep = rng.choice(["-", "-", "-", "_"])
    s = sep.join(parts + [num])
    if rng.random() < 0.2:
        s = s.upper()
    return s if len(s) >= 8 else rng.choice(words) + sep + s


# ---------------------------------------------------------------- tables ---
# name: (label, generator, held_out)
FAMILIES = {
    "b64_random":     (1, pos_b64_random, False),
    "hex_key":        (1, pos_hex_key, False),
    "urlsafe_token":  (1, pos_urlsafe_token, False),
    "jwt":            (1, pos_jwt, False),
    "prefixed_key":   (1, pos_prefixed_key, False),
    "human_password": (1, pos_human_password, False),
    "session_id":     (1, pos_session_id, False),
    "base32_otp":     (1, pos_base32_otp, True),
    "aws_shaped":     (1, pos_aws_shaped, True),
    "pm_password":    (1, pos_pm_password, True),
    "uuid":           (0, neg_uuid, False),
    "iso_timestamp":  (0, neg_iso_timestamp, False),
    "number":         (0, neg_number, False),
    "speed":          (0, neg_speed, False),
    "compass":        (0, neg_compass, False),
    "fault_codes":    (0, neg_fault_codes, False),
    "hostname":       (0, neg_hostname, False),
    "url_path":       (0, neg_url_path, False),
    "version":        (0, neg_version, False),
    "enum_word":      (0, neg_enum_word, False),
    "sentence":       (0, neg_sentence, False),
    "hex_color":      (0, neg_hex_color, False),
    "can_id":         (0, neg_can_id, False),
    "identifier":     (0, neg_identifier, False),
    "mqtt_topic":     (0, neg_mqtt_topic, True),
    "user_agent":     (0, neg_user_agent, True),
    "mac_address":    (0, neg_mac_address, True),
}
HELDOUT = sorted(n for n, (_, _, h) in FAMILIES.items() if h)


# ------------------------------------------- final held-out (v1 freeze) ---
# Added after the first evaluation, BEFORE the feature set was revised, and
# never used for training or tuning: a second, untouched generalisation test.
def pos_basic_auth_b64(rng):
    user = rng.choice(["diag", "bench", "fleet", "admin", "svc", "ota"])
    return _b64((user + ":" + pos_human_password(rng)).encode())


def pos_hex_0x_privkey(rng):
    return "0x" + _s(rng, HEXL, 64)


def neg_gps_pair(rng):
    return rng.choice(["lat=%.5f;lon=%.5f", "%.6f,%.6f", "(%.4f, %.4f)"]) % (
        rng.uniform(-90, 90), rng.uniform(-180, 180))


def neg_signal_dump(rng):
    sig = ["EngineSpeed", "Throttle", "BrakePedal", "SteerAngle", "SoC",
           "CoolantTemp", "GearPos", "WheelFL", "YawRate"]
    return ";".join("%s=%d%s" % (rng.choice(sig), rng.randint(0, 9000),
                                 rng.choice(["rpm", "%", "deg", "", "C"]))
                    for _ in range(rng.randint(2, 4)))


FAMILIES.update({
    "basic_auth_b64": (1, pos_basic_auth_b64, True),
    "hex_0x_privkey": (1, pos_hex_0x_privkey, True),
    "gps_pair":       (0, neg_gps_pair, True),
    "signal_dump":    (0, neg_signal_dump, True),
})
FINAL_HELDOUT = ["basic_auth_b64", "hex_0x_privkey", "gps_pair", "signal_dump"]

# Training negative added after the rules-engine report that "device=bench-07"
# was masked (appended last so every other family keeps its samples).
FAMILIES["device_name"] = (0, neg_device_name, False)
HELDOUT = sorted(n for n, (_, _, h) in FAMILIES.items() if h)


def sample_key(rng, label):
    """Key for one sample. Both classes get neutral keys, empty keys and
    secret-ish keys so that the key features cannot carry the decision."""
    r = rng.random()
    if label == 1:
        if r < 0.45:
            return rng.choice(NEUTRAL_KEYS)
        if r < 0.70:
            return None
        if r < 0.80:
            return rng.choice(TELEMETRY_KEYS)
        return rng.choice(SECRET_KEYS)
    if r < 0.40:
        return rng.choice(NEUTRAL_KEYS)
    if r < 0.60:
        return None
    if r < 0.85:
        return rng.choice(TELEMETRY_KEYS)
    return rng.choice(SECRETISH_NEUTRAL + SECRET_KEYS[:4])


def generate(n_per_family, seed, families=None):
    """List of (family, key bytes|None, value bytes, label)."""
    rng = random.Random(seed)
    out = []
    for name in (families or list(FAMILIES)):
        label, fn, _ = FAMILIES[name]
        for _ in range(n_per_family):
            k = sample_key(rng, label)
            out.append((name, None if k is None else k.encode("ascii"),
                        fn(rng).encode("latin-1"), label))
    return out


if __name__ == "__main__":
    # Show a few examples of every family (stdout only, nothing saved).
    rng = random.Random(1)
    for name, (label, fn, held) in FAMILIES.items():
        print("%-15s %d %s %s" % (name, label, "H" if held else " ",
                                  " | ".join(fn(rng) for _ in range(2))[:110]))

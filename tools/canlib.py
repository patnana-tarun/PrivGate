#!/usr/bin/env python3
"""
canlib.py
------------------------------------------------------------------------------
CAN helpers shared by the PrivGate CAN tools (Python 3 standard library only):

  records    LINKTYPE_CAN_SOCKETCAN (227) records: 8-byte header (id + flags
             BIG-endian, len, FD flags, 2 reserved) + data; 16 bytes for
             classic CAN, 72 for CAN FD (like Linux candump -l / Wireshark)
  ISO-TP     split a diagnostic message into Single / First / Consecutive
             Frames (ISO 15765-2, normal addressing, classic or FD)
  J1939      29-bit ids, PGNs, TP.BAM / TP.CM RTS + TP.DT transport
  slcan      ASCII lines "t7E88...." for slcan adapters and privgw --can-tx
  scenario   BenchCan: the "Northwind Test Fleet" CAN bus with known
             canaries and decoys (same ids as pg_can.c's built-in rules):
               0x0C4 speed/rpm (decoy)      0x3E8 GNSS lat/lon int32 1e-7
               0x3E9 odometer (decoy)       0x5A0 driver id card, 8 ASCII
               0x7DF/0x7E0 -> 0x7E8         OBD-II 09 02 VIN, UDS 22 F1 90
                                            VIN, UDS 27 seed/key, UDS F195
                                            software version (decoy)
               0x18DAF110 -> 0x18DA10F1     UDS VIN on 29-bit diagnostics
               J1939 0x18FEF3xx             Vehicle Position (PGN 65267)
               J1939 BAM 0x1CECFFxx/EBFFxx  VIN (PGN 65260), driver id (65131)
               0x1A0 "HVAC=ON " body frame  unknown id: decoy except strict
  views      decode_views(records): what a reader of the stored pcap could
             learn: every frame's data, every ISO-TP / J1939 TP message
             reassembled, and text for the known signals ("lat=48.1371543",
             "seed=A1B2C3D4", "speed_kph=87.40"). check_leaks.py searches the
             canaries and decoys in these views.
------------------------------------------------------------------------------
"""
from __future__ import annotations

import random
import struct
from typing import Dict, Iterable, List, Optional, Tuple

LINKTYPE_CAN = 227
CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
CANFD_FDF = 0x04
FD_LENS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64]

PGN_TP_CM, PGN_TP_DT = 0xEC00, 0xEB00
PGN_VIN, PGN_DRIVER_ID, PGN_VP, PGN_CCVS = 0xFEEC, 0xFE6B, 0xFEF3, 0xFEF1

ID_SPEED, ID_GNSS, ID_ODO, ID_DRIVER, ID_BODY = 0x0C4, 0x3E8, 0x3E9, 0x5A0, 0x1A0
ID_OBD_REQ, ID_ECU_REQ, ID_ECU_RSP = 0x7DF, 0x7E0, 0x7E8
ID_UDS29_REQ, ID_UDS29_RSP = 0x18DA10F1, 0x18DAF110
SA_TCU = 0x28


# ------------------------------------------------------------- records ----
class Frame:
    """One CAN frame (decoded record)."""
    __slots__ = ("id", "ext", "rtr", "err", "fd", "data", "ts", "bad")

    def __init__(self, can_id: int, data: bytes = b"", ext: Optional[bool] = None,
                 rtr: bool = False, err: bool = False, fd: bool = False,
                 ts: float = 0.0, bad: bool = False):
        self.id = can_id
        self.ext = (can_id > 0x7FF) if ext is None else ext
        self.rtr, self.err, self.fd = rtr, err, fd
        self.data = bytes(data)
        self.ts = ts
        self.bad = bad

    def label(self) -> str:
        return f"0x{self.id:08X}" if self.ext else f"0x{self.id:03X}"


def record(fr: Frame) -> bytes:
    """LINKTYPE_CAN_SOCKETCAN record for a frame (16 or 72 bytes)."""
    word = (fr.id & 0x1FFFFFFF) | CAN_EFF_FLAG if fr.ext else fr.id & 0x7FF
    if fr.rtr:
        word |= CAN_RTR_FLAG
    if fr.err:
        word |= CAN_ERR_FLAG
    size = 64 if fr.fd else 8
    if len(fr.data) > size:
        raise ValueError("data too long")
    flags = CANFD_FDF if fr.fd else 0
    return struct.pack(">IBBBB", word, len(fr.data), flags, 0, 0) + fr.data.ljust(size, b"\0")


def parse_record(data: bytes, ts: float = 0.0) -> Frame:
    """Decode a 227 record; Frame.bad = True if it is malformed."""
    if len(data) < 8:
        return Frame(0, b"", False, ts=ts, bad=True)
    word, length, flags, res0, _res1 = struct.unpack(">IBBBB", data[:8])
    ext = bool(word & CAN_EFF_FLAG)
    can_id = word & (0x1FFFFFFF if ext else 0x7FF)
    fd = bool(flags & CANFD_FDF) or len(data) == 72 or length > 8
    bad = (length & 0x80) != 0 or res0 != 0 or 8 + length > len(data) or \
        (fd and length not in FD_LENS)
    payload = b"" if bad or (word & CAN_RTR_FLAG) else data[8:8 + length]
    return Frame(can_id, payload, ext, bool(word & CAN_RTR_FLAG), bool(word & CAN_ERR_FLAG),
                 fd, ts, bad)


def slcan_line(fr: Frame) -> str:
    """slcan ASCII (no '\\r'): tIIILDD.. / TIIIIIIIILDD.. / dIIIL.. (FD)."""
    if fr.fd:
        kind = "D" if fr.ext else "d"
        dlc = FD_LENS.index(len(fr.data)) if len(fr.data) in FD_LENS else 15
    else:
        kind = ("R" if fr.rtr else "T") if fr.ext else ("r" if fr.rtr else "t")
        dlc = len(fr.data)
    ident = f"{fr.id:08X}" if fr.ext else f"{fr.id:03X}"
    return f"{kind}{ident}{dlc:X}" + ("" if fr.rtr else fr.data.hex().upper())


# -------------------------------------------------------------- ISO-TP ----
def isotp_frames(msg: bytes, fd: bool = False, pad: int = 0xAA) -> List[bytes]:
    """Split msg into ISO-TP frame payloads (normal addressing)."""
    out: List[bytes] = []
    if not fd and len(msg) <= 7:
        return [(bytes([len(msg)]) + msg).ljust(8, bytes([pad]))]
    if fd and len(msg) <= 62:
        body = (bytes([0, len(msg)]) if len(msg) > 7 else bytes([len(msg)])) + msg
        size = next(n for n in FD_LENS if n >= len(body))
        return [body.ljust(size, bytes([pad]))]
    width = 64 if fd else 8
    first = bytes([0x10 | (len(msg) >> 8), len(msg) & 0xFF]) + msg[:width - 2]
    out.append(first)
    pos, sn = width - 2, 1
    while pos < len(msg):
        chunk = msg[pos:pos + width - 1]
        cf = bytes([0x20 | (sn & 0x0F)]) + chunk
        if not fd:
            cf = cf.ljust(8, bytes([pad]))
        else:
            cf = cf.ljust(next(n for n in FD_LENS if n >= len(cf)), bytes([pad]))
        out.append(cf)
        pos += width - 1
        sn = (sn + 1) & 0x0F
    return out


# --------------------------------------------------------------- J1939 ----
def j1939_id(pgn: int, sa: int, da: int = 0xFF, prio: int = 6) -> int:
    pf = (pgn >> 8) & 0xFF
    ps = da if pf < 240 else pgn & 0xFF
    return (prio << 26) | ((pgn & 0x30000) << 8) | (pf << 16) | (ps << 8) | sa


def j1939_pgn(can_id: int) -> int:
    pgn = (can_id >> 8) & 0x3FFFF
    if ((pgn >> 8) & 0xFF) < 240:
        pgn &= 0x3FF00
    return pgn


def j1939_tp(payload: bytes, pgn: int, sa: int, da: int = 0xFF) -> List[Frame]:
    """TP.BAM (da = 0xFF) or TP.CM RTS + TP.DT frames for a long PGN."""
    packets = (len(payload) + 6) // 7
    ctrl = 0x20 if da == 0xFF else 0x10
    cm = bytes([ctrl, len(payload) & 0xFF, len(payload) >> 8, packets,
                0xFF if da == 0xFF else packets]) + struct.pack("<I", pgn)[:3]
    out = [Frame(j1939_id(PGN_TP_CM, sa, da, 7), cm, True)]
    for seq in range(1, packets + 1):
        chunk = payload[(seq - 1) * 7:seq * 7].ljust(7, b"\xFF")
        out.append(Frame(j1939_id(PGN_TP_DT, sa, da, 7), bytes([seq]) + chunk, True))
    if da != 0xFF:          # receiver's EOM ack (from da to sa)
        eom = bytes([0x13, len(payload) & 0xFF, len(payload) >> 8, packets, 0xFF]) + \
            struct.pack("<I", pgn)[:3]
        out.append(Frame(j1939_id(PGN_TP_CM, da, sa, 7), eom, True))
    return out


def e7(value: float) -> int:
    return int(round(value * 1e7))


# ------------------------------------------------------------- scenario ----
class BenchCan:
    """Deterministic fake CAN bus of one test vehicle, with a manifest."""

    VIN_CHARS = "ABCDEFGHJKLMNPRSTUVWXYZ0123456789"

    def __init__(self, seed: int = 7, name: str = "can_bench"):
        self.rng = random.Random(seed)
        self.name = name
        self.manifest: List[dict] = []
        self._n = 0
        self.vin = self.fake_vin()
        self.lat = self.rng.uniform(47.6, 54.4)
        self.lon = self.rng.uniform(6.2, 14.8)
        self.decoys_written = set()

    # -- fake values
    def fake_vin(self) -> str:
        wmi = self.rng.choice(["ZQX", "PGQ", "QZW", "XQN"])   # invented: VINs never use Q
        return wmi + "".join(self.rng.choice(self.VIN_CHARS) for _ in range(14))

    def coord(self, which: str) -> float:
        """Random walk with a non-zero 3rd and 4th decimal (testable tiers)."""
        step = self.rng.uniform(-0.0004, 0.0004)
        if which == "lat":
            self.lat += step
            value = self.lat
        else:
            self.lon += step
            value = self.lon
        text = list(f"{value:.7f}")
        dot = text.index(".")
        for k in (dot + 3, dot + 4):
            if text[k] == "0":
                text[k] = "7"
        return float("".join(text))

    # -- manifest
    def canary(self, ctype: str, secret: str, can_id: int, case: str,
               policy_min: str = "lenient") -> None:
        self._n += 1
        entry = {"kind": "canary", "type": ctype, "secret": secret, "proto": "CAN",
                 "can_id": f"0x{can_id:X}", "case": case,
                 "id": f"{self.name}/{self._n:05d}"}
        if policy_min != "lenient":
            entry["policy_min"] = policy_min
        self.manifest.append(entry)

    def decoy(self, dtype: str, value: str, policy_max: str = "strict") -> None:
        key = (dtype, value, policy_max)
        if key in self.decoys_written:
            for d in self.manifest:
                if d.get("kind") == "decoy" and d["value"] == value:
                    d["count"] = d.get("count", 1) + 1
            return
        self.decoys_written.add(key)
        entry = {"kind": "decoy", "type": dtype, "value": value, "proto": "CAN"}
        if policy_max != "strict":
            entry["policy_max"] = policy_max
        self.manifest.append(entry)

    # -- message builders (return frames, record canaries / decoys)
    def speed(self) -> List[Frame]:
        self.decoy("can_speed", "speed_kph=87.40")
        return [Frame(ID_SPEED, struct.pack("<HHI", 8740, 2150, 0))]

    def odometer(self) -> List[Frame]:
        self.decoy("can_odometer", "odometer_km=123456")
        return [Frame(ID_ODO, struct.pack("<IHH", 123456, 612, 0))]

    def gnss(self) -> List[Frame]:
        lat, lon = self.coord("lat"), self.coord("lon")
        self.canary("gps", f"lat={lat:.7f}"[:-1], ID_GNSS, "0x3E8 GNSS lat")
        self.canary("gps", f"lon={lon:.7f}"[:-1], ID_GNSS, "0x3E8 GNSS lon")
        return [Frame(ID_GNSS, struct.pack("<ii", e7(lat), e7(lon)))]

    def driver_card(self) -> List[Frame]:
        card = "D" + "".join(self.rng.choice("0123456789") for _ in range(7))
        self.canary("driver_id", card, ID_DRIVER, "0x5A0 driver card")
        return [Frame(ID_DRIVER, card.encode())]

    def body(self) -> List[Frame]:
        self.decoy("can_unknown", "HVAC=ON ", policy_max="standard")
        return [Frame(ID_BODY, b"HVAC=ON ")]

    def obd_vin(self) -> List[Frame]:
        self.canary("vin", self.vin[3:], ID_ECU_RSP, "OBD-II 09 02 VIN")
        out = [Frame(ID_OBD_REQ, bytes([2, 0x09, 0x02]).ljust(8, b"\xAA"))]
        out += [Frame(ID_ECU_RSP, d) for d in isotp_frames(b"\x49\x02\x01" + self.vin.encode())]
        return out

    def uds_vin(self, fd: bool = False, ext: bool = False) -> List[Frame]:
        req_id, rsp_id = (ID_UDS29_REQ, ID_UDS29_RSP) if ext else (ID_ECU_REQ, ID_ECU_RSP)
        case = f"UDS 62 F1 90 VIN{' 29-bit' if ext else ''}{' CAN FD' if fd else ''}"
        self.canary("vin", self.vin[3:], rsp_id, case)
        out = [Frame(req_id, bytes([3, 0x22, 0xF1, 0x90]).ljust(8, b"\xAA"), ext)]
        out += [Frame(rsp_id, d, ext, fd=fd)
                for d in isotp_frames(b"\x62\xF1\x90" + self.vin.encode(), fd=fd)]
        return out

    def uds_sw_version(self) -> List[Frame]:
        version = b"SWV-4.2.1-NW"
        self.decoy("uds_sw_version", version.decode())
        out = [Frame(ID_ECU_REQ, bytes([3, 0x22, 0xF1, 0x95]).ljust(8, b"\xAA"))]
        out += [Frame(ID_ECU_RSP, d) for d in isotp_frames(b"\x62\xF1\x95" + version)]
        return out

    def uds_security(self) -> List[Frame]:
        seed = bytes(self.rng.randrange(1, 256) for _ in range(4))
        key = bytes(self.rng.randrange(1, 256) for _ in range(4))
        self.canary("token", "seed=" + seed.hex().upper(), ID_ECU_RSP, "UDS 67 01 seed")
        self.canary("token", "key=" + key.hex().upper(), ID_ECU_REQ, "UDS 27 02 key")
        return [Frame(ID_ECU_REQ, bytes([2, 0x27, 0x01]).ljust(8, b"\xAA")),
                Frame(ID_ECU_RSP, isotp_frames(b"\x67\x01" + seed)[0]),
                Frame(ID_ECU_REQ, isotp_frames(b"\x27\x02" + key)[0]),
                Frame(ID_ECU_RSP, bytes([2, 0x67, 0x02]).ljust(8, b"\xAA"))]

    def j1939_position(self) -> List[Frame]:
        lat, lon = self.coord("lat"), self.coord("lon")
        self.canary("gps", f"lat={lat:.7f}"[:-1], j1939_id(PGN_VP, SA_TCU), "J1939 65267 lat")
        self.canary("gps", f"lon={lon:.7f}"[:-1], j1939_id(PGN_VP, SA_TCU), "J1939 65267 lon")
        raw = struct.pack("<II", e7(lat + 210.0), e7(lon + 210.0))
        return [Frame(j1939_id(PGN_VP, SA_TCU), raw, True)]

    def j1939_speed(self) -> List[Frame]:
        self.decoy("j1939_ccvs", "j1939_speed_kph=72.50")
        data = bytes([0xFF]) + struct.pack("<H", int(72.5 * 256)) + b"\xFF" * 5
        return [Frame(j1939_id(PGN_CCVS, 0x00), data, True)]

    def j1939_vin(self, da: int = 0xFF) -> List[Frame]:
        self.canary("vin", self.vin[3:], j1939_id(PGN_TP_DT, SA_TCU, da),
                    f"J1939 65260 VIN via {'BAM' if da == 0xFF else 'RTS/CTS'}")
        return j1939_tp(self.vin.encode() + b"*", PGN_VIN, SA_TCU, da)

    def j1939_driver(self) -> List[Frame]:
        ident = "NWDRV-" + "".join(self.rng.choice("0123456789") for _ in range(5))
        self.canary("driver_id", ident, j1939_id(PGN_TP_DT, SA_TCU), "J1939 65131 driver id")
        return j1939_tp(ident.encode() + b"**", PGN_DRIVER_ID, SA_TCU)

    def cycle(self, k: int) -> List[Frame]:
        """One round of bus traffic; diagnostics every few rounds."""
        out = self.speed() + self.gnss() + self.odometer() + self.j1939_speed()
        if k % 2 == 0:
            out += self.j1939_position() + self.body()
        if k % 5 == 0:
            out += self.driver_card()
        if k % 10 == 1:
            out += self.obd_vin()
        if k % 10 == 3:
            out += self.uds_vin()
        if k % 10 == 5:
            out += self.uds_security() + self.uds_sw_version()
        if k % 10 == 7:
            out += self.j1939_vin() + self.j1939_driver()
        if k % 20 == 9:
            out += self.uds_vin(ext=True)
        return out

    def meta(self, generator: str) -> dict:
        return {"kind": "meta", "generator": generator, "proto": "CAN",
                "note": "all data invented; secrets are checked in decoded CAN views"}


# ------------------------------------------------------- decoded views ----
def _isotp_reassemble(frames: List[Frame]) -> List[Tuple[str, bytes]]:
    """Messages per sender id; broken / partial messages are kept too."""
    out: List[Tuple[str, bytes]] = []
    state: Dict[Tuple[int, bool], dict] = {}
    for fr in frames:
        if fr.bad or fr.rtr or fr.err or not fr.data:
            continue
        diag = (0x700 <= fr.id <= 0x7FF) if not fr.ext else ((fr.id >> 16) & 0xFF) in (0xDA, 0xDB)
        if not diag:
            continue
        key, d = (fr.id, fr.ext), fr.data
        pci = d[0] >> 4
        if pci == 0:
            n, start = d[0] & 0x0F, 1
            if n == 0 and len(d) > 8:
                n, start = d[1], 2
            out.append((f"isotp {fr.label()}", d[start:start + n]))
            state.pop(key, None)
        elif pci == 1 and len(d) >= 2:
            total, start = ((d[0] & 0x0F) << 8) | d[1], 2
            if total == 0 and len(d) >= 6:
                total, start = struct.unpack(">I", d[2:6])[0], 6
            if key in state:
                out.append((f"isotp {fr.label()} (partial)", bytes(state[key]["buf"])))
            state[key] = {"total": total, "buf": bytearray(d[start:start + total])}
        elif pci == 2:
            st = state.get(key)
            body = d[1:]
            if st is None:
                out.append((f"isotp {fr.label()} (orphan CF)", body))
                continue
            st["buf"] += body[:max(0, st["total"] - len(st["buf"]))]
            if len(st["buf"]) >= st["total"]:
                out.append((f"isotp {fr.label()}", bytes(st["buf"])))
                del state[key]
    for key, st in state.items():
        out.append((f"isotp 0x{key[0]:X} (partial)", bytes(st["buf"])))
    return out


def _j1939_tp_reassemble(frames: List[Frame]) -> List[Tuple[str, bytes]]:
    out: List[Tuple[str, bytes]] = []
    sessions: Dict[Tuple[int, int], dict] = {}
    for fr in frames:
        if fr.bad or not fr.ext or len(fr.data) < 1:
            continue
        pgn = j1939_pgn(fr.id)
        sa = fr.id & 0xFF
        da = (fr.id >> 8) & 0xFF
        if pgn == PGN_TP_CM and len(fr.data) >= 8 and fr.data[0] in (0x10, 0x20):
            size = fr.data[1] | (fr.data[2] << 8)
            tpgn = fr.data[5] | (fr.data[6] << 8) | (fr.data[7] << 16)
            sessions[(sa, da)] = {"size": size, "pgn": tpgn, "buf": bytearray()}
        elif pgn == PGN_TP_DT:
            s = sessions.get((sa, da))
            if s is None:
                out.append((f"j1939 tp 0x{fr.id:08X} (orphan)", fr.data[1:]))
                continue
            s["buf"] += fr.data[1:8]
            if len(s["buf"]) >= s["size"]:
                out.append((f"j1939 pgn {s['pgn']}", bytes(s["buf"][:s["size"]])))
                del sessions[(sa, da)]
    for (sa, _da), s in sessions.items():
        out.append((f"j1939 pgn {s['pgn']} from 0x{sa:02X} (partial)", bytes(s["buf"])))
    return out


def _signal_text(fr: Frame) -> Optional[str]:
    d = fr.data
    if fr.bad or fr.err or fr.rtr:
        return None
    if not fr.ext and fr.id == ID_GNSS and len(d) >= 8:
        lat, lon = struct.unpack("<ii", d[:8])
        return f"lat={lat / 1e7:.7f} lon={lon / 1e7:.7f}"
    if not fr.ext and fr.id == ID_SPEED and len(d) >= 4:
        speed, rpm = struct.unpack("<HH", d[:4])
        return f"speed_kph={speed / 100:.2f} rpm={rpm}"
    if not fr.ext and fr.id == ID_ODO and len(d) >= 4:
        return f"odometer_km={struct.unpack('<I', d[:4])[0]}"
    if fr.ext and j1939_pgn(fr.id) == PGN_VP and len(d) >= 8:
        lat, lon = struct.unpack("<II", d[:8])
        parts = []
        for name, raw in (("lat", lat), ("lon", lon)):
            parts.append(f"{name}=NA" if raw == 0xFFFFFFFF else f"{name}={raw / 1e7 - 210:.7f}")
        return " ".join(parts)
    if fr.ext and j1939_pgn(fr.id) == PGN_CCVS and len(d) >= 3:
        return f"j1939_speed_kph={struct.unpack('<H', d[1:3])[0] / 256:.2f}"
    return None


def _diag_text(msg: bytes) -> Optional[str]:
    if len(msg) >= 2 and msg[0] == 0x67 and msg[1] & 1:
        return "seed=" + msg[2:].hex().upper()
    if len(msg) >= 2 and msg[0] == 0x27 and msg[1] and not msg[1] & 1:
        return "key=" + msg[2:].hex().upper()
    return None


def frames_from_records(records: Iterable) -> List[Frame]:
    """pcaplib Records (linktype 227) -> Frames in file order."""
    return [parse_record(r.data, r.ts) for r in records]


def decode_views(records: Iterable) -> List[Tuple[str, bytes]]:
    """Everything readable from stored CAN records, as (label, bytes)."""
    frames = frames_from_records(records)
    views: List[Tuple[str, bytes]] = []
    for fr in frames:
        if fr.data:
            views.append((f"can {fr.label()}", fr.data))
        text = _signal_text(fr)
        if text:
            views.append((f"signal {fr.label()}", text.encode()))
    for label, msg in _isotp_reassemble(frames):
        views.append((label, msg))
        text = _diag_text(msg)
        if text:
            views.append((label + " text", text.encode()))
    views.extend(_j1939_tp_reassemble(frames))
    return views

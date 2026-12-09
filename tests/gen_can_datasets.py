#!/usr/bin/env python3
"""
gen_can_datasets.py
------------------------------------------------------------------------------
Generates the CAN test captures in tests/datasets/ (LINKTYPE_CAN_SOCKETCAN,
227) with manifests of their canaries and decoys. FAKE data only.

    python3 tests/gen_can_datasets.py          # writes tests/datasets/can_*

  can_bench.pcap / .jsonl   60 rounds of the bench bus (tools/canlib.py
                            BenchCan): GNSS, driver card, OBD-II and UDS VIN,
                            UDS seed/key, J1939 position / VIN / driver id,
                            decoys (speed, odometer, software version, an
                            unknown body frame that only strict wipes)
  can_edge.pcap / .jsonl    one record per edge case: orphan / out-of-order
                            / late Consecutive Frames, CAN FD and 29-bit UDS
                            VIN, J1939 RTS/CTS VIN, UDS 2E F1 90 write,
                            malformed records (length > 8 without FD flag,
                            reserved byte, CAN XL flag, cut record), error
                            and remote frames
  can_bench.slcan           the bench rounds as slcan lines, for
                            privgw --can-tx (Pi-only self-test)

Check a gateway run with:
    build/host/privgw -r tests/datasets/can_bench.pcap -o /tmp/pg_can -q
    python3 tools/check_leaks.py -m tests/datasets/can_bench.jsonl /tmp/pg_can
------------------------------------------------------------------------------
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
from canlib import (CANFD_FDF, ID_ECU_REQ, ID_ECU_RSP, LINKTYPE_CAN,  # noqa: E402
                    BenchCan, Frame, isotp_frames, record, slcan_line)
from pcaplib import write_pcap  # noqa: E402

OUT_DIR = os.path.join(HERE, "datasets")
T0 = 1765000000.0                    # fixed start time: reproducible files


def write_manifest(path, bench, generator):
    with open(path, "w", encoding="utf-8") as out:
        out.write(json.dumps(bench.meta(generator), separators=(",", ":")) + "\n")
        for entry in bench.manifest:
            out.write(json.dumps(entry, separators=(",", ":")) + "\n")


def bench_capture():
    bench = BenchCan(seed=227, name="can_bench")
    frames = []
    for k in range(60):
        frames += bench.cycle(k)
    items = [(T0 + i * 0.002, record(fr)) for i, fr in enumerate(frames)]
    pcap = os.path.join(OUT_DIR, "can_bench.pcap")
    write_pcap(pcap, items, linktype=LINKTYPE_CAN)
    write_manifest(os.path.join(OUT_DIR, "can_bench.jsonl"), bench, "tests/gen_can_datasets.py")
    with open(os.path.join(OUT_DIR, "can_bench.slcan"), "w", encoding="ascii") as out:
        out.write("# bench bus as slcan lines (privgw --can-tx); canaries: can_bench.jsonl\n")
        for fr in frames:
            if not fr.fd:
                out.write(slcan_line(fr) + "\n")
    return pcap, len(items)


def raw_record(word, length, flags, res0, data, size=None):
    body = struct.pack(">IBBBB", word, length, flags, res0, 0) + data
    return body if size is None else body[:size].ljust(size, b"\0")


def edge_capture():
    bench = BenchCan(seed=228, name="can_edge")
    vin = bench.vin
    items = []
    t = [T0]

    def add(data, gap=0.002):
        t[0] += gap
        items.append((t[0], data))

    def add_frame(fr, gap=0.002):
        add(record(fr), gap)

    # 1. orphan Consecutive Frame (its First Frame was lost): data wiped
    tail = vin[10:17]
    bench.canary("vin", tail, ID_ECU_RSP, "orphan CF (lost FF)")
    add_frame(Frame(ID_ECU_RSP, bytes([0x22]) + tail.encode()))
    # 2. out-of-sequence CF: FF, then SN 2 instead of 1
    bench.canary("vin", vin[3:], ID_ECU_RSP, "out-of-sequence CF")
    msg = b"\x49\x02\x01" + vin.encode()
    ff, cf1, cf2 = isotp_frames(msg)
    bench.canary("vin", cf2[1:].decode("latin-1").rstrip("\xaa"), ID_ECU_RSP, "CF after a gap")
    add_frame(Frame(ID_ECU_RSP, ff))
    add_frame(Frame(ID_ECU_RSP, cf2))           # SN 2 where 1 is due -> wiped
    add_frame(Frame(ID_ECU_RSP, cf1))           # flow broken -> wiped too
    # 3. late CF (> 1 s after the FF)
    vin2 = bench.fake_vin()
    bench.canary("vin", vin2[3:], ID_ECU_RSP, "late CF (N_Cr timeout)")
    ff, cf1, cf2 = isotp_frames(b"\x62\xF1\x90" + vin2.encode())
    add_frame(Frame(ID_ECU_RSP, ff))
    add_frame(Frame(ID_ECU_RSP, cf1), gap=1.5)
    add_frame(Frame(ID_ECU_RSP, cf2))
    # 4. CAN FD single frame (escape length) with the UDS VIN
    for fr in bench.uds_vin(fd=True):
        add_frame(fr)
    # 5. 29-bit UDS VIN, J1939 VIN via RTS/CTS, UDS WriteDataByIdentifier VIN
    for fr in bench.uds_vin(ext=True) + bench.j1939_vin(da=0x00):
        add_frame(fr)
    vin3 = bench.fake_vin()
    bench.canary("vin", vin3[3:], ID_ECU_REQ, "UDS 2E F1 90 write VIN")
    for data in isotp_frames(b"\x2E\xF1\x90" + vin3.encode()):
        add_frame(Frame(ID_ECU_REQ, data))
    # 6. malformed records: data must be wiped, header kept
    bench.canary("malformed", "LEN12SECRET!", 0x123, "len 12 without FD flag")
    add(raw_record(0x123, 12, 0, 0, b"LEN12SECRET!"))
    bench.canary("malformed", "RSVDSEC1", 0x124, "reserved byte set")
    add(raw_record(0x124, 8, 0, 0x5A, b"RSVDSEC1"))
    bench.canary("malformed", "XLFLAGS1", 0x125, "CAN XL flag")
    add(raw_record(0x125, 0x88, 0, 0, b"XLFLAGS1"))
    bench.canary("malformed", "CUTREC", 0x126, "record shorter than len")
    add(raw_record(0x126, 8, 0, 0, b"CUTREC"))
    bench.canary("malformed", "FDLEN9XX9", 0x127, "FD length 9 is invalid")
    add(raw_record(0x127, 9, CANFD_FDF, 0, b"FDLEN9XX9".ljust(64, b"\0")))
    # 7. error frame and remote frame: kept as they are
    add_frame(Frame(0x004, bytes([0, 4, 0, 0, 0, 0, 0, 0]), err=True))
    add_frame(Frame(0x0C4, b"", rtr=True))
    # 8. the usual decoys and an unknown id
    for fr in bench.speed() + bench.odometer() + bench.body() + bench.uds_sw_version():
        add_frame(fr)
    pcap = os.path.join(OUT_DIR, "can_edge.pcap")
    write_pcap(pcap, items, linktype=LINKTYPE_CAN)
    write_manifest(os.path.join(OUT_DIR, "can_edge.jsonl"), bench, "tests/gen_can_datasets.py")
    return pcap, len(items)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    for path, count in (bench_capture(), edge_capture()):
        print(f"wrote {os.path.relpath(path)}: {count} CAN records")


if __name__ == "__main__":
    main()

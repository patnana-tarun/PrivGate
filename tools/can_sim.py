#!/usr/bin/env python3
"""
can_sim.py
------------------------------------------------------------------------------
Fake vehicle CAN bus for the PrivGate bench (the CAN twin of vehicle_sim.py).
Sends the BenchCan traffic of tools/canlib.py - engine speed, odometer,
GNSS on 0x3E8, driver card on 0x5A0, OBD-II / UDS VIN over ISO-TP, UDS
SecurityAccess seed/key, J1939 vehicle position, J1939 TP VIN and driver id -
and writes a manifest of every canary and decoy for tools/check_leaks.py.
All data is invented.

Outputs (pick one):
  --iface vcan0 | can0     Linux SocketCAN (Python standard library AF_CAN)
  --slcan /dev/ttyACM0     USB-CAN adapter speaking slcan / Lawicel
                           (CANable, ...): opened in NORMAL mode so it ACKs
  --slcan-file FILE        write slcan lines for privgw --can-tx on the Pi

Usage:
  python3 tools/can_sim.py --iface vcan0 --cycles 100 --rate 500 --manifest run.jsonl
  python3 tools/can_sim.py --slcan /dev/ttyACM0 --bitrate 500000 --duration 120 \\
          --rate 300 --manifest run.jsonl
  python3 tools/can_sim.py --slcan-file bench.slcan --cycles 200 --manifest run.jsonl
then on the gateway side:
  python3 tools/check_leaks.py --manifest run.jsonl --policy standard <privgw out dir>

Python 3 standard library only (Linux for --iface; any POSIX for --slcan).
------------------------------------------------------------------------------
"""
import argparse
import errno
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from canlib import BenchCan, Frame, slcan_line  # noqa: E402

SLCAN_RATES = {10000: 0, 20000: 1, 50000: 2, 100000: 3, 125000: 4,
               250000: 5, 500000: 6, 800000: 7, 1000000: 8}


class SocketCanOut:
    """CAN_RAW socket; CAN FD frames if the interface MTU allows them."""

    def __init__(self, iface: str, fd: bool):
        import socket
        self.socket_mod = socket
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.fd = fd
        if fd:
            self.sock.setsockopt(socket.SOL_CAN_RAW, socket.CAN_RAW_FD_FRAMES, 1)
        self.sock.bind((iface,))
        self.name = iface

    def send(self, fr: Frame) -> None:
        can_id = fr.id | (0x80000000 if fr.ext else 0) | (0x40000000 if fr.rtr else 0)
        if fr.fd:
            if not self.fd:
                return
            pkt = struct.pack("=IBBxx64s", can_id, len(fr.data), 0x04, fr.data)
        else:
            pkt = struct.pack("=IB3x8s", can_id, len(fr.data), fr.data)
        for _ in range(200):
            try:
                self.sock.send(pkt)
                return
            except OSError as exc:       # real controller: TX queue full
                if exc.errno != errno.ENOBUFS:
                    raise
                time.sleep(0.001)
        raise OSError(errno.ENOBUFS, "%s: TX queue stays full (is the bus ACKing?)" % self.name)

    def close(self) -> None:
        self.sock.close()


class SlcanOut:
    """slcan adapter on a serial port, normal mode (transmits and ACKs)."""

    def __init__(self, tty: str, bitrate: int):
        import termios
        import tty as ttymod
        if bitrate not in SLCAN_RATES:
            raise SystemExit("can_sim: slcan offers %s bit/s" % sorted(SLCAN_RATES))
        self.fd = os.open(tty, os.O_RDWR | os.O_NOCTTY)
        ttymod.setraw(self.fd)
        attrs = termios.tcgetattr(self.fd)
        attrs[4] = attrs[5] = termios.B115200
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        for cmd in ("C", "S%d" % SLCAN_RATES[bitrate], "O"):
            os.write(self.fd, (cmd + "\r").encode())
            time.sleep(0.02)
        self.name = tty

    def send(self, fr: Frame) -> None:
        if fr.fd:
            return                       # classic adapters: no CAN FD
        os.write(self.fd, (slcan_line(fr) + "\r").encode())

    def close(self) -> None:
        os.write(self.fd, b"C\r")
        os.close(self.fd)


class FileOut:
    def __init__(self, path: str):
        self.out = open(path, "w", encoding="ascii")
        self.out.write("# can_sim.py bench bus as slcan lines (privgw --can-tx)\n")
        self.name = path

    def send(self, fr: Frame) -> None:
        if not fr.fd:
            self.out.write(slcan_line(fr) + "\n")

    def close(self) -> None:
        self.out.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[2],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    out = ap.add_mutually_exclusive_group(required=True)
    out.add_argument("--iface", help="SocketCAN interface (vcan0, can0)")
    out.add_argument("--slcan", metavar="TTY", help="slcan adapter (/dev/ttyACM0)")
    out.add_argument("--slcan-file", metavar="FILE", help="write slcan lines")
    ap.add_argument("--bitrate", type=int, default=500000, help="slcan bit rate")
    ap.add_argument("--rate", type=float, default=200.0, help="frames per second (0 = flat out)")
    ap.add_argument("--cycles", type=int, default=0, help="bench rounds (0 = until --duration)")
    ap.add_argument("--duration", type=float, default=0.0, help="seconds (0 = until --cycles)")
    ap.add_argument("--fd", action="store_true", help="also send a CAN FD UDS VIN (SocketCAN)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--manifest", help="write canaries / decoys (JSON lines)")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()
    if args.cycles <= 0 and args.duration <= 0:
        args.cycles = 50 if args.slcan_file else 0
        if args.cycles == 0:
            args.duration = 30.0

    bench = BenchCan(seed=args.seed, name="can_sim")
    if args.iface:
        sink = SocketCanOut(args.iface, args.fd)
    elif args.slcan:
        sink = SlcanOut(args.slcan, args.bitrate)
    else:
        sink = FileOut(args.slcan_file)

    period = 1.0 / args.rate if args.rate > 0 and not args.slcan_file else 0.0
    start = time.monotonic()
    due = start
    sent = k = 0
    try:
        while True:
            if args.cycles and k >= args.cycles:
                break
            if args.duration and time.monotonic() - start >= args.duration:
                break
            frames = bench.cycle(k)
            if args.fd and k % 10 == 9:
                frames += bench.uds_vin(fd=True)
            for fr in frames:
                if period:
                    due += period
                    delay = due - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                sink.send(fr)
                sent += 1
            k += 1
    except KeyboardInterrupt:
        pass
    finally:
        sink.close()

    if args.manifest:
        with open(args.manifest, "w", encoding="utf-8") as mf:
            mf.write(json.dumps(bench.meta("tools/can_sim.py"), separators=(",", ":")) + "\n")
            for entry in bench.manifest:
                mf.write(json.dumps(entry, separators=(",", ":")) + "\n")
    if not args.quiet:
        canaries = sum(1 for e in bench.manifest if e.get("kind") == "canary")
        print("[can_sim] %s: %d frames in %d rounds, %.1f s, %d canaries%s" %
              (sink.name, sent, k, time.monotonic() - start, canaries,
               " -> " + args.manifest if args.manifest else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

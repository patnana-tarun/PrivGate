#!/usr/bin/env python3
"""
check_leaks.py
------------------------------------------------------------------------------
PrivGate leak checker (AT-3, AT-4, AT-6, AT-9): proves that no injected
canary secret is stored and that every decoy survived unchanged.

    check_leaks.py --manifest M.jsonl [--manifest M2.jsonl ...]
                   [--policy lenient|standard|strict] [--json REPORT.json]
                   [--require-coverage] [--numbered N] [--all-files]
                   FILE_OR_DIR...

Inputs: the manifests written by vehicle_sim.py / gen_canary_pcaps.py
(docs/INTERFACES.md) and the stored files (pcap, .pcap.part, or folders,
searched recursively for *.pcap and *.pcap.part; --all-files also scans the
raw bytes of every other file in those folders, e.g. a --state-dir).

For every canary it checks
  1. FULL   : `secret` appears anywhere in the raw bytes of any file, in any
              rebuilt TCP stream (per flow and direction, ordered by seq) or
              in any UDP payload  -> leak
  2. PARTIAL: if the canary has "flow" + "seq" (or "offset"), the stored
              stream is compared byte by byte at that position; any
              character that survived unmasked (alphanumeric, not '0',
              outside the "keep" ranges) -> leak. This finds a leaked tail
              after a split segment, which (1) cannot see.
For every decoy it counts `value` in the rebuilt streams + UDP payloads;
fewer than "count" (default 1) -> decoy changed.
CAN captures (link type 227, tools/canlib.py): every frame's data, every
ISO-TP and J1939 TP message REASSEMBLED (a VIN is never contiguous in raw
CAN bytes) and text for the known signals ("lat=48.1371543", "seed=...")
are searched as well, and count for the decoys.

--policy (default standard) skips canaries with "policy_min" above it and
decoys with "policy_max" below it (order: lenient < standard < strict).
--require-coverage fails when a positional canary's bytes are not in the
stored streams at all (guards against a vacuous pass when frames vanish).
--numbered N counts the `"pg_seq":K` UDP packets of vehicle_sim.py
--numbered (AT-2): captured, duplicates, missing.

Exit status: 0 = no leak and no decoy changed (and coverage, if asked),
1 = failure, 2 = usage / input error. Python 3 standard library only.
------------------------------------------------------------------------------
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcaplib import parse_pcap_bytes, rebuild_streams  # noqa: E402
from canlib import LINKTYPE_CAN, decode_views  # noqa: E402

POLICIES = {"lenient": 0, "standard": 1, "strict": 2}


# ---------------------------------------------------------------- inputs --
def load_manifests(paths: List[str]) -> Tuple[List[dict], List[dict]]:
    canaries, decoys = [], []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise SystemExit(f"{path}:{lineno}: bad JSON: {exc}")
                obj.setdefault("_src", os.path.basename(path))
                if obj.get("kind") == "canary" and obj.get("secret"):
                    canaries.append(obj)
                elif obj.get("kind") == "decoy" and obj.get("value"):
                    decoys.append(obj)
    return canaries, decoys


def collect_files(targets: List[str], all_files: bool, skip: Set[str]) -> Tuple[List[str], List[str]]:
    """(pcap-like files, other files to raw-scan), sorted by name."""
    pcaps, others = [], []
    for target in targets:
        if os.path.isdir(target):
            for root, _, names in os.walk(target):
                for name in sorted(names):
                    path = os.path.join(root, name)
                    if os.path.realpath(path) in skip:
                        continue
                    if name.endswith(".pcap") or name.endswith(".pcap.part"):
                        pcaps.append(path)
                    elif all_files and os.path.isfile(path):
                        others.append(path)
        elif os.path.isfile(target):
            pcaps.append(target)
        else:
            raise SystemExit(f"not found: {target}")
    return sorted(set(pcaps)), sorted(set(others))


# ------------------------------------------------------ multi-string find --
class _Group:
    """Secrets of similar length searched with one strided k-gram table."""

    def __init__(self, secrets: Set[bytes], k: int):
        self.secrets = secrets
        self.k = k
        min_len = min(len(x) for x in secrets)
        # every occurrence of a secret of length >= min_len contains a k-gram
        # starting at a multiple of `stride` (counted from the run start)
        self.stride = max(1, min_len - k + 1)
        alphabet = sorted(set(b"".join(secrets)))
        cls = b"".join(re.escape(bytes([c])) for c in alphabet)
        self.run_re = re.compile(b"[" + cls + b"]{%d,}" % min_len)
        # gram -> {(offset in secret, secret length)}: bounded by the shapes
        # of the secrets, not by their number (thousands of GPS values that
        # all start with "48.1" share one entry)
        grams: Dict[bytes, Set[Tuple[int, int]]] = defaultdict(set)
        for sec in secrets:
            n = len(sec)
            for off in range(n - k + 1):
                grams[sec[off:off + k]].add((off, n))
        self.grams = {g: tuple(v) for g, v in grams.items()}
        self.seen: Set[bytes] = set()

    def feed(self, blob: bytes, found: Dict[bytes, List[str]], label: str) -> None:
        k, stride, grams, secrets, seen = self.k, self.stride, self.grams, self.secrets, self.seen
        for match in self.run_re.finditer(blob):
            run = match.group()
            if run in seen:
                continue   # first source only (location reporting is best effort)
            seen.add(run)
            end = len(run)
            for i in range(0, end - k + 1, stride):
                pairs = grams.get(run[i:i + k])
                if pairs:
                    for off, n in pairs:
                        st = i - off
                        if st >= 0 and st + n <= end:
                            cand = run[st:st + n]
                            if cand in secrets:
                                where = found.setdefault(cand, [])
                                if len(where) < 5 and label not in where:
                                    where.append(label)


class MultiFinder:
    """Finds which of many byte strings occur in large blobs.

    Every occurrence of a secret lies inside a maximal run of bytes drawn
    from the alphabet of its group. Runs are found with one C-speed regex,
    de-duplicated, and probed every `stride` bytes in a k-gram table of all
    offsets of all secrets. Short (< 4 byte) secrets use bytes.find.
    """

    def __init__(self, secrets: Set[bytes]):
        self.short = {x for x in secrets if len(x) < 4}
        self.found: Dict[bytes, List[str]] = {}   # secret -> where first seen
        mid = {x for x in secrets if 4 <= len(x) < 12}
        long_ = {x for x in secrets if len(x) >= 12}
        self.groups = []
        if mid:
            self.groups.append(_Group(mid, 4))
        if long_:
            self.groups.append(_Group(long_, 8))

    def feed(self, blob: bytes, label: str) -> None:
        for sec in self.short:
            if sec not in self.found and sec in blob:
                self.found[sec] = [label]
        for group in self.groups:
            group.feed(blob, self.found, label)


# --------------------------------------------------------------- checks ---
def verifiable(secret: str, keep: List[List[int]]) -> List[int]:
    kept = set()
    for start, end in keep or []:
        kept.update(range(start, end))
    return [i for i, ch in enumerate(secret)
            if ch.isascii() and ch.isalnum() and ch != "0" and i not in kept]


def positional(canary: dict, sessions, stats: dict) -> Optional[dict]:
    """Compare the stored stream at the canary's position. Returns a leak
    record, or None. Updates stats['covered'/'missing']."""
    secret = canary["secret"].encode()
    for stream in sessions.get(canary["flow"], []):
        if "seq" in canary:
            off = stream.offset_of(int(canary["seq"]))
        elif stream.syn_seen:
            off = int(canary["offset"])
        else:
            continue
        window = stream.window(off, len(secret))
        if window is None:
            continue
        stats["covered"] += 1
        survived = [i for i in verifiable(canary["secret"], canary.get("keep"))
                    if window[i] == secret[i]]
        if survived:
            return {"positions": survived,
                    "stored": window.decode("latin-1"),
                    "survived": "".join(canary["secret"][i] for i in survived)}
        return None
    stats["missing"] += 1
    return None


def _outside_clock(sec: bytes, blob: bytes) -> bool:
    """True if `sec` occurs in `blob` anywhere other than right after "<digit>:"."""
    i = blob.find(sec)
    while i >= 0:
        if not (i >= 2 and blob[i - 1] == 0x3A and 0x30 <= blob[i - 2] <= 0x39):
            return True
        i = blob.find(sec, i + 1)
    return False


def numbered_report(udp_payloads: List[bytes], expected: int) -> dict:
    seq_re = re.compile(rb'"pg_seq":(\d+)')
    seen: Dict[int, int] = defaultdict(int)
    for payload in udp_payloads:
        for m in seq_re.finditer(payload):
            seen[int(m.group(1))] += 1
    got = set(seen)
    missing = sorted(set(range(expected)) - got) if expected else []
    ranges, start, prev = [], None, None
    for n in missing:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            ranges.append([start, prev])
            start = prev = n
    if start is not None:
        ranges.append([start, prev])
    return {"expected": expected, "captured_unique": len(got & set(range(expected)))
            if expected else len(got), "duplicates": sum(v - 1 for v in seen.values()),
            "missing": len(missing), "missing_ranges": ranges[:50]}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan stored PrivGate pcaps for canaries and changed decoys.",
        epilog="See tools/README.md for the manifest semantics.")
    parser.add_argument("targets", nargs="+", metavar="FILE_OR_DIR")
    parser.add_argument("--manifest", "-m", action="append", required=True)
    parser.add_argument("--policy", default="standard", choices=sorted(POLICIES))
    parser.add_argument("--json", metavar="REPORT", help="write a JSON report")
    parser.add_argument("--require-coverage", action="store_true",
                        help="fail if a positional canary is not in the stored streams")
    parser.add_argument("--numbered", type=int, metavar="N", default=None,
                        help="count vehicle_sim --numbered UDP packets 0..N-1")
    parser.add_argument("--all-files", action="store_true",
                        help="also raw-scan non-pcap files found in folders")
    parser.add_argument("--max-details", type=int, default=40)
    parser.add_argument("-q", "--quiet", action="store_true")
    args = parser.parse_args()
    t0 = time.time()

    canaries_all, decoys_all = load_manifests(args.manifest)
    level = POLICIES[args.policy]
    canaries = [c for c in canaries_all if POLICIES.get(c.get("policy_min", "lenient"), 0) <= level]
    decoys = [d for d in decoys_all if POLICIES.get(d.get("policy_max", "strict"), 2) >= level]
    skip = {os.path.realpath(p) for p in args.manifest}
    pcaps, others = collect_files(args.targets, args.all_files, skip)
    if not pcaps and not others:
        print("check_leaks: no stored files found", file=sys.stderr)
        return 2

    # ---- read everything: raw bytes + records (in file-name order)
    finder = MultiFinder({c["secret"].encode() for c in canaries})
    raw_blobs: List[Tuple[str, bytes]] = []
    records, file_notes, total_bytes = [], [], 0
    for path in pcaps + others:
        with open(path, "rb") as handle:
            blob = handle.read()
        total_bytes += len(blob)
        raw_blobs.append((path, blob))
        if path in pcaps:
            parsed = parse_pcap_bytes(blob, path)
            if parsed.error:
                file_notes.append(f"{path}: {parsed.error} (raw bytes scanned only)")
            elif parsed.truncated:
                file_notes.append(f"{path}: truncated last record (tolerated)")
            records.extend(parsed.records)
    can_records = [r for r in records if r.linktype == LINKTYPE_CAN]
    streams, udp = rebuild_streams([r for r in records if r.linktype != LINKTYPE_CAN])
    can_views = decode_views(can_records) if can_records else []
    # streams and UDP payloads first so a hit is reported with its flow
    for stream in streams:
        finder.feed(bytes(stream.data), f"tcp {stream.flow}")
    for pkt in udp:
        finder.feed(pkt.payload, f"udp {pkt.flow}")
    for label, view in can_views:
        finder.feed(view, label)
    for path, blob in raw_blobs:
        finder.feed(blob, f"file {path}")
    found = finder.found
    where = found
    # A GPS prefix such as "11.602" is short enough to turn up inside a clock
    # time ("...T19:00:11.602Z"). Hits of GPS canaries right after "<digit>:"
    # are not charged; a GPS value is never written that way (JSON "lat":,
    # form lat=, CSV ,). The positional check below is unaffected.
    gps_secrets = {c["secret"].encode() for c in canaries
                   if c["type"].startswith("gps") and c["secret"].encode() in found}
    clock_only = 0
    if gps_secrets:
        scan = [bytes(s.data) for s in streams] + [p.payload for p in udp] + \
            [view for _, view in can_views] + [b for _, b in raw_blobs]
        for sec in gps_secrets:
            if not any(_outside_clock(sec, blob) for blob in scan):
                del found[sec]
                clock_only += 1

    sessions: Dict[str, list] = defaultdict(list)
    for stream in streams:
        sessions[stream.flow].append(stream)
    pos_stats = {"covered": 0, "missing": 0}
    by_type: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    leaks, uncovered = [], []
    # A full hit of a secret that occurs several times (a VIN in the topic and
    # in the JSON, a maker-code context) is charged to the canaries whose own
    # position leaked; only if every positioned copy was masked (the hit is
    # elsewhere) is it charged to the first unpositioned / any copy.
    results = []
    for canary in canaries:
        part, here = None, "n/a"
        if "flow" in canary and ("seq" in canary or "offset" in canary):
            before = pos_stats["missing"]
            part = positional(canary, sessions, pos_stats)
            if pos_stats["missing"] > before:
                uncovered.append(canary)
                here = "not stored"
            else:
                here = "leaked" if part else "masked"
        results.append((canary, part, here))
    charged: Set[bytes] = set()
    for canary, part, here in results:
        sec = canary["secret"].encode()
        if sec in found and here != "masked":
            charged.add(sec)
    for canary, part, here in results:
        row = by_type[canary["type"]]
        row["checked"] += 1
        if here == "not stored":
            row["not_stored"] += 1
        sec = canary["secret"].encode()
        leak = None
        if sec in found and (here != "masked" or sec not in charged):
            charged.add(sec)
            leak = {"how": "full", "where": where.get(sec, [])[:5], "at_position": here}
            if part:
                leak.update(part)
            row["full"] += 1
        elif part:
            leak = dict(part, how="partial", at_position=here)
            row["partial"] += 1
        if leak:
            row["leaked"] += 1
            details = {k: canary[k] for k in ("id", "type", "case", "split", "proto",
                                              "flow", "seq", "offset", "policy_min")
                       if k in canary}
            details["secret"] = canary["secret"]
            details.update(leak)
            leaks.append(details)

    # ---- decoys
    expected: Dict[str, int] = defaultdict(int)
    dtypes: Dict[str, str] = {}
    for d in decoys:
        expected[d["value"]] += int(d.get("count", 1))
        dtypes[d["value"]] = d.get("type", "?")
    blobs = [bytes(s.data) for s in streams] + [p.payload for p in udp] + \
        [view for label, view in can_views if label.startswith(("signal", "isotp", "j1939"))
         or label.startswith("can ")]
    if not blobs:                       # e.g. --zero-headers output: raw bytes only
        blobs = [b for _, b in raw_blobs]
    decoy_rows = []
    for value, need in expected.items():
        enc = value.encode()
        have = sum(b.count(enc) for b in blobs)
        decoy_rows.append({"type": dtypes[value], "value": value, "expected": need,
                           "found": have, "changed": max(0, need - have)})
    decoys_changed = [r for r in decoy_rows if r["changed"]]
    numbered = numbered_report([p.payload for p in udp], args.numbered) \
        if args.numbered is not None else None

    ok = not leaks and not decoys_changed and not (args.require_coverage and uncovered)
    report = {
        "ok": ok, "policy": args.policy, "manifests": args.manifest,
        "files": len(pcaps) + len(others), "bytes": total_bytes,
        "frames": len(records), "tcp_streams": len(streams), "udp_packets": len(udp),
        "can_frames": len(can_records),
        "canaries_total": len(canaries_all), "canaries_checked": len(canaries),
        "canaries_skipped_by_policy": len(canaries_all) - len(canaries),
        "leaked": len(leaks), "positional": pos_stats, "gps_clock_only": clock_only,
        "by_type": {k: dict(v) for k, v in sorted(by_type.items())},
        "decoys_checked": len(decoy_rows), "decoys_changed": len(decoys_changed),
        "decoys": decoy_rows, "leaks": leaks, "notes": file_notes,
        "uncovered": [c.get("id", c["secret"][:4] + "...") for c in uncovered[:100]],
        "numbered": numbered, "seconds": round(time.time() - t0, 2),
    }
    if args.json:
        with open(args.json, "w") as out:
            json.dump(report, out, indent=1)

    if not args.quiet:
        print(f"check_leaks: policy {args.policy}, {report['files']} file(s), "
              f"{total_bytes / 1e6:.1f} MB, {len(records)} frames, {len(streams)} TCP "
              f"streams, {len(udp)} UDP packets"
              f"{f', {len(can_records)} CAN frames' if can_records else ''} "
              f"({report['seconds']} s)")
        for note in file_notes:
            print("  note:", note)
        print(f"  {'canary type':<18}{'checked':>8}{'leaked':>8}{'full':>6}"
              f"{'partial':>8}{'not stored':>11}")
        for ctype, row in sorted(by_type.items()):
            print(f"  {ctype:<18}{row['checked']:>8}{row['leaked']:>8}{row['full']:>6}"
                  f"{row['partial']:>8}{row['not_stored']:>11}")
        print(f"  canaries: {len(canaries)} checked, {len(leaks)} LEAKED, "
              f"{report['canaries_skipped_by_policy']} not required under {args.policy}; "
              f"positional: {pos_stats['covered']} compared, {pos_stats['missing']} not stored")
        if clock_only:
            print(f"  note: {clock_only} GPS value(s) found only inside clock times "
                  f"(HH:MM:SS.fff), not counted")
        print(f"  decoys:   {len(decoy_rows)} checked, {len(decoys_changed)} CHANGED")
        for row in decoys_changed[:args.max_details]:
            print(f"    CHANGED {row['type']:<12} {row['value']!r}: expected "
                  f"{row['expected']}, found {row['found']}")
        for leak in leaks[:args.max_details]:
            extra = (f" survived {leak['survived']!r} at {leak['positions'][:12]}"
                     if leak["how"] == "partial" else f" in {leak['where'][:2]}")
            print(f"    LEAK {leak.get('id', '?')} {leak['type']} [{leak.get('case', '')}]"
                  f" split={leak.get('split', '-')} {leak['how']}:"
                  f" secret {leak['secret']!r}{extra}")
        if len(leaks) > args.max_details:
            print(f"    ... {len(leaks) - args.max_details} more leaks (see --json)")
        if args.require_coverage and uncovered:
            print(f"  COVERAGE: {len(uncovered)} positional canaries not in the stored "
                  f"streams (frames missing?), e.g. {report['uncovered'][:3]}")
        if numbered:
            print(f"  numbered: expected {numbered['expected']}, captured "
                  f"{numbered['captured_unique']}, missing {numbered['missing']}, "
                  f"duplicates {numbered['duplicates']}")
        print("  RESULT:", "PASS (0 leaked canaries, 0 decoys changed)" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

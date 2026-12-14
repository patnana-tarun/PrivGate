#!/usr/bin/env python3
"""
tests/test_check_leaks.py : regression tests for tools/check_leaks.py

    python3 tests/test_check_leaks.py          (make host-test-checker)

A short GPS canary (e.g. "11.602") also appears inside clock times such as
"...T19:00:11.602Z". The Pi 4 strict run of 14 Dec 2026 reported such hits as
leaks. These cases pin the rule: GPS hits right after "<digit>:" are not
charged, a real GPS leak still fails, and other canary types are unaffected.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..", "tools")
sys.path.insert(0, TOOLS)
from pcaplib import udp_frame, write_pcap  # noqa: E402

CHECK = os.path.join(TOOLS, "check_leaks.py")


def run_case(name, payload, canaries, expect_ok, expect_clock=None):
    with tempfile.TemporaryDirectory() as tmp:
        pcap = os.path.join(tmp, "stored.pcap")
        write_pcap(pcap, [udp_frame("10.0.0.2", "10.0.0.1", 40000, 5555, payload)], start_ts=1.0e9)
        man = os.path.join(tmp, "m.jsonl")
        with open(man, "w") as f:
            for c in canaries:
                f.write(json.dumps(dict(c, kind="canary")) + "\n")
        rep = os.path.join(tmp, "r.json")
        proc = subprocess.run([sys.executable, CHECK, "--policy", "strict", "-m", man, "--json", rep, "-q", pcap],
                              capture_output=True, text=True)
        with open(rep) as f:
            report = json.load(f)
    ok = report["ok"] is expect_ok and (proc.returncode == 0) is expect_ok
    if expect_clock is not None:
        ok = ok and report["gps_clock_only"] == expect_clock
    print(f"  {'ok  ' if ok else 'FAIL'} {name}: ok={report['ok']} leaked={report['leaked']} "
          f"gps_clock_only={report['gps_clock_only']}")
    return ok


def main():
    ts = b'"ts":"2026-12-14T19:00:11.602Z"'
    gps3 = {"type": "gps_3dec", "secret": "11.602", "policy_min": "standard"}
    gps2 = {"type": "gps_2dec", "secret": "11.60", "policy_min": "strict"}
    cases = [
        ("GPS digits only inside a clock time -> pass",
         b'{"vin":"NWF**************",' + ts + b',"lon":00.000000}', [gps3, gps2], True, 2),
        ("GPS value stored in the clear -> leak",
         b'{' + ts + b',"lon":11.602417}', [gps3, gps2], False),
        ("GPS value after a form '=' -> leak",
         b'lon=11.602417&' + ts, [gps3], False),
        ("non-GPS canary inside a clock time -> still a leak",
         b'{' + ts + b'}', [{"type": "id", "secret": "11.602Z", "policy_min": "lenient"}], False),
    ]
    results = [run_case(*c) for c in cases]
    print(f"[test_check_leaks] {sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())

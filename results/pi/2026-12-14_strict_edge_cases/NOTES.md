# Strict edge cases on the Pi 4 (QNX 8.0.0), 14 Dec 2026

Policy strict from the first frame. Simulator runs (plain, --split,
--ai-rate 0.5, 15 s flood) checked with tools/check_leaks.py --policy strict,
plus 26 hand-made probes (probes.py) for shapes the rules-level red team
(results/redteam.md) did not reach. Each finding was confirmed in the stored
bytes, not only by the checker.

## Leaks found, then fixed (commit "Fix five strict leaks found on the Pi")
1. gzip HTTP body (Content-Encoding) stored byte for byte -> body wiped.
2. UTF-16LE JSON body kept its password -> UTF-16/32 bodies and payloads wiped.
3. GPS as integer 1e-7 degrees ("lat_e7") unmasked -> scaled GPS rules _e5.._e9.
4. VIN as a DNS query label -> DNS / mDNS / LLMNR names go through the VIN rule.
5. Base64 token starting with '/' under an unknown key (ML 0.268 < 0.30):
   tokenish() took every '/' value for a path -> path only if it looks like one.

## After the fix (after_fix/)
All 26 probes and the '/'-base64 token: not found in the stored pcaps.
Simulator, strict: 16,318 canaries compared at their own position, 0 leaked;
0 of 95 decoys changed. The checker's remaining 10 gps_2dec/gps_3dec hits are
all inside timestamps ("11.602" in "...T19:00:11.602Z").
tools/check_leaks.py now ignores GPS hits right after "<digit>:" (a clock
time) and prints how many it skipped (tests/test_check_leaks.py), so these
10 no longer read as LEAKED / RESULT: FAIL. The stored pcaps of this run were
not kept, so the files above are the old output.

## Not leaks (behaviour, listed in the edge-case report)
- IP fragments, IPv6 and ICMP payloads are wiped (fail closed: data lost).
- Flood at ~15k msg/s: 183,206 frames (~47 %) dropped at the ring, no crash.
- Ignored ports (22, 8088) are not stored at all.
- Checker: short GPS strings match timestamps; the shared "NWF" maker code
  matches across files; "changed" decoys are often "expected 1, found 0".

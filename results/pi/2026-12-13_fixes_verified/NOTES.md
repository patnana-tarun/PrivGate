# Fixes verified on the Pi 4 (QNX 8.0.0), 13 Dec 2026

Build: branch qnx-first-build with `--ignore-ports` and policy restore.
Pi: `OUTDIR=/data/privgw sh tools/pi/demo_up.sh` (ignore 22,8088), simulator
at 20 msg/s, dashboard open, `ssh ... cat /dev/privgw/clean | wireshark -k -i -`.

## Policy restore (pi_state.txt)
Policy set to strict from the dashboard (01:32:34), then `kill -9`:
`[privgw] restart 1: restored policy strict from /data/privgw/.privgw-policy
(command line: standard)`; /dev/privgw/policy = strict. Downtime 365 ms
(first heartbeat 127 ms after start); before: 1,150 ms.

## Ignored management traffic
After 61 s: 4,903 frames, 2,435 ignored (SSH + dashboard), 0 drops. Stored
frames by port: 8080 1524, 1883 1013, 5555 508; none on 22 or 8088. With the
Wireshark pipe running, file 0002 grew ~690 KB/min (before: 8 MB in < 1 s and
a "hang" restart). Latency p50 33 us, p99 393 us (before: ~160 us / 4.4 ms).

## Leak check, file 0002 (strict for its whole span)
leak_check_strict_file_0002.txt reports 6,286 gps_2dec/gps_3dec "leaks", all
`at_position: not stored`: the file starts mid-session, so no canary could be
matched to its own message (positional: 0 compared) and the checker fell back
to searching each short GPS string anywhere. All 8 distinct strings ("51.10",
"51.103", "14.55", "10.00", ...) were found only inside timestamp decoys such
as `"ts":"2026-12-13T18:07:51.103Z"`. Every stored GPS field is fully zeroed
(`"lat":00.000000`), as strict requires. No other type leaked (VIN, token,
password, card, e-mail, phone, id, ai: 0). The 962 "changed" decoys are
expected-1-found-0: the file covers ~1 minute of a ~50-minute manifest.
Checker limitation noted: the substring fallback for short GPS canaries
matches timestamps; a run with one policy from the first frame avoids it.

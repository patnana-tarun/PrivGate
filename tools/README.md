# tools/: Laptop tools: simulator, leak checker, canary datasets, plots

[Main README](../README.md) | contract: [docs/INTERFACES.md](../docs/INTERFACES.md)

These tools produce the evidence for **AT-2** (numbered packets), **AT-3**
(0 canaries in any stored file), **AT-4** (0 decoys changed) and the plots
for **AT-5 / AT-6**. All of them run on the laptop (or in CI) with the
**Python 3 standard library only**; `plot_results.py` also needs matplotlib
from the repo's `.venv`. All data is fake: Northwind Test Fleet, invented VIN
maker codes `ZQX` / `PGV` / `NWF`, `example.com` mail, test-range cards, generic
random tokens.

| File | What it does |
| --- | --- |
| `vehicle_sim.py` | Fake vehicle fleet: MQTT / HTTP / UDP-JSON traffic with canaries and decoys, writes a manifest, serves `GET /raw` |
| `check_leaks.py` | Scans stored pcaps (raw bytes + rebuilt TCP streams + UDP payloads + decoded CAN views) for canaries and changed decoys |
| `can_sim.py` | Fake vehicle CAN bus (GNSS, driver card, OBD-II / UDS VIN over ISO-TP, seed/key, J1939) to SocketCAN (`--iface vcan0`), a USB slcan adapter (`--slcan /dev/ttyACM0`) or an slcan file for `privgw --can-tx`; writes a manifest |
| `canlib.py` | CAN helpers shared by `can_sim.py`, `check_leaks.py` and `tests/gen_can_datasets.py`: `LINKTYPE_CAN_SOCKETCAN` records, slcan lines, ISO-TP and J1939 transport framing, the bench scenario, decoded views (ISO-TP / J1939 reassembly, signal text) for the leak check |
| `can_linux_up.sh` | Root: `vcan0`, or a real `can0` with bit rate and listen-only on/off |
| `can_rules.example` | Example `--can-rules` file: the built-in bench rules plus commented real-vehicle examples |
| `pi/can_up.sh`, `pi/can_down.sh` | Pi 4 + Waveshare 2-CH CAN HAT: `MODE=check / selftest / desk / passive`, second supervisor, dashboard on `:8089` |
| `gen_canary_pcaps.py` | Writes `tests/datasets/canary_*.pcap` + `.jsonl` (AT-3 / AT-4 offline) |
| `pcaplib.py` | Shared pcap read / write, Ethernet/IPv4/TCP/UDP frame builder, TCP stream rebuild |
| `plot_results.py` | PNG plots from `results/latency/` and the supervisor restart log |
| `../tests/test_e2e.sh` | Replays every canary dataset through `privgw` under every policy, then `check_leaks.py` (`make host-test-e2e`) |

CAN quick reference (Pi 4 with the CAN HAT: [runbook section 8](../docs/RUNBOOK.md#8-can-bus-on-the-pi-4)):

```sh
sudo sh tools/can_linux_up.sh vcan
build/host/privgw --can vcan0 -o /tmp/pg_can &
python3 tools/can_sim.py --iface vcan0 --cycles 100 --rate 500 --manifest can.jsonl
python3 tools/check_leaks.py --manifest can.jsonl --policy standard /tmp/pg_can
python3 tools/can_sim.py --slcan-file bench.slcan --cycles 200 --manifest bench.jsonl   # for --can-tx
```

Other tools in this folder belong to other work packages (`bench_sink.c`,
`cpu_hog.c`, `at5_latency.sh`, `at6_fault_test.sh`, `at8_resmgr_test.sh`,
`at9_soak.sh`, `golden.sh`, `ml/`); see their file headers.

---

## Bench quick reference (laptop 10.0.0.2 → Pi 10.0.0.1)

On the **Pi** (QNX), as root:

```sh
bench_sink -q &                                   # accepts 1883 + 8080 TCP, 5555 UDP
privgw-sup -- privgw -i genet0 -o /data/privgw -s 8M -k 0 --policy standard &
privgw-web --raw-url http://10.0.0.2:8090/raw &   # dashboard on :8088
```
(`genet0` = the Pi 4's Ethernet port; check with `ifconfig`.)

On the **laptop**:

```sh
# AT-3 + AT-4 live: canaries split across segments, then normal traffic
python3 tools/vehicle_sim.py --split --count 2000 --rate 20 --manifest at3_split.jsonl --seed 1
python3 tools/vehicle_sim.py --duration 300 --rate 20 --manifest at3_run.jsonl --seed 2
scp -r qnxuser@10.0.0.1:/data/privgw ./stored            # copy the CLEAN files back
python3 tools/check_leaks.py --policy standard --json at3_report.json \
    -m at3_split.jsonl -m at3_run.jsonl ./stored
```
Repeat with `--policy strict` / `lenient` after switching the policy
(`echo strict > /dev/privgw/policy` on the Pi, or the dashboard buttons);
use a fresh output folder or separate manifests per policy run.

```sh
# AT-2: 10,000 numbered UDP packets; compare with the gateway's drop counters
python3 tools/vehicle_sim.py --numbered 10000 --rate 500
scp -r qnxuser@10.0.0.1:/data/privgw ./stored_at2
python3 tools/check_leaks.py -m /dev/null --numbered 10000 ./stored_at2
cat /dev/privgw/stats      # on the Pi: drops_bpf + drops_ring
```
Pass rule: `sent (10000) = captured + drops_bpf + drops_ring`. The check
prints `captured`, `missing` (with the missing ranges in `--json`) and
`duplicates`.

## Laptop-only (no Pi)

```sh
make host                                        # build/host/privgw, bench_sink, ...
make host-test-e2e                               # AT-3/AT-4 replay, all policies
python3 tools/gen_canary_pcaps.py                # regenerate the datasets (make canary-data)
build/host/privgw -r tests/datasets/canary_splits.pcap -o /tmp/out --policy standard --state-dir none -k 0 -q
python3 tools/check_leaks.py --policy standard -m tests/datasets/canary_splits.jsonl /tmp/out

# live on loopback (needs root / CAP_NET_RAW for privgw -i lo)
build/host/bench_sink -q &
sudo build/host/privgw -i lo -o /tmp/live --state-dir none --duration 30 -q &
python3 tools/vehicle_sim.py --target 127.0.0.1 --split --count 500 --manifest /tmp/live.jsonl --raw-bind 127.0.0.1
python3 tools/check_leaks.py -m /tmp/live.jsonl /tmp/live
```
`tests/test_e2e.sh` runs the loopback test automatically when it has
`CAP_NET_RAW` (`sudo setcap cap_net_raw+ep build/host/privgw`), and says
`SKIP` otherwise.

---

## vehicle_sim.py

| Flag | Default | Meaning |
| --- | --- | --- |
| `--target ADDR` | `10.0.0.1` | sink address (`127.0.0.1` for local runs) |
| `--mqtt-port / --http-port / --udp-port` | `1883 / 8080 / 5555` | sink ports |
| `--rate R` | `10` | messages per second over all protocols (`0` = as fast as possible) |
| `--duration SEC` / `--count N` | 60 s if neither | stop condition |
| `--vehicles N` | `4` | fleet size (one MQTT connection per vehicle, one shared HTTP connection) |
| `--protos LIST` | `mqtt,http,udp` | which protocols to send |
| `--ai-rate F` | `0.3` | share of telemetry messages with a secret under an unknown key |
| `--manifest FILE.jsonl` | – | write every injected canary and the decoys |
| `--split` | off | send every TCP message as 2 segments (TCP_NODELAY, 2 `send()` calls, 4-20 ms pause) cut at a random position from up to 6 bytes before a canary (inside its key) to its end |
| `--numbered N` | – | AT-2 mode: send only N UDP packets `{"pg_seq":K,"of":N,...}`, then stop |
| `--pad B` | `200` | padding bytes per numbered packet |
| `--raw-port / --raw-bind` | `8090 / 0.0.0.0` | `GET /raw` server (CORS `*`): `{"items":[{"t","proto","dst","len","text"}]}`, last 20 messages, text max 240 chars, non-printables as `.` |
| `--no-raw` | – | do not serve `/raw` |
| `--seed S` | time | identities, values and split points are reproducible for a seed |
| `-q` | – | no progress lines |

Traffic: MQTT 3.1.1 CONNECT (client id `nwf-<VIN>-tcu`, username, password),
PUBLISH QoS 0 to `fleet/<VIN>/telemetry` (sometimes 3 PUBLISH in one send);
HTTP login form, JSON API with `Authorization: Bearer`, `Cookie: sid=`,
`?token=`, payment form (Luhn-valid `400000…` card + `cvv=`), profile JSON
with `+49` phone, telemetry POST with `?api_key=`; UDP JSON telemetry. Every
message carries the decoys `"speed_kph":87.4`, `"odometer_km":123456`, an
ISO `"ts"`, a UUID `"request_id"`, `"compass":"north"` / `compass=north` and
`P0420`. The sink may drop connections: the simulator reconnects with
back-off and counts failed messages (their canaries are not written to the
manifest). At the end it prints messages / bytes per protocol, connects,
drops, split sends and canaries per type.

## check_leaks.py

```text
check_leaks.py --manifest M.jsonl [--manifest M2.jsonl ...] [--policy lenient|standard|strict]
               [--json REPORT] [--require-coverage] [--numbered N] [--all-files]
               [--max-details N] [-q] FILE_OR_DIR...
```
Folders are searched recursively for `*.pcap` and `*.pcap.part` (a
truncated last record is tolerated and noted); `--all-files` also scans the
raw bytes of every other file there (e.g. a `--state-dir`). Manifest files
are never scanned. ~100 MB with ~20k manifest lines takes about 10 s.

For every canary required under `--policy` (default `standard`):

1. **full**: `secret` found anywhere in the raw bytes of a file, a rebuilt
   TCP stream (per flow and direction, ordered by seq, split at a new SYN;
   overlaps: first copy wins; holes remembered) or a UDP payload.
2. **partial**: if the canary has `flow` + `seq` (datasets) or `flow` +
   `offset` (simulator; offset from SYN+1), the stored stream is compared at
   exactly that position. Each character of `secret` that is ASCII
   alphanumeric, not `0` and not inside a `keep` range must differ from the
   stored byte. One surviving character = leak. This finds the leaked tail
   of a value cut at a segment end, which (1) cannot. With
   `--require-coverage`, a positioned canary whose bytes are not stored at
   all also fails (guards against a pass because frames vanished).

A full hit of a secret that occurs at several positions (a VIN in the topic
and in the JSON) is charged to the copies whose own position leaked.
Decoys: `value` is counted in the rebuilt streams + UDP payloads; fewer than
`count` (default 1) → **changed**. Exit 0 only with 0 leaks and 0 changed
decoys. The table shows per type: checked, leaked, full, partial, not stored;
each leak line names the canary `id`, `case`, `split` position and the
characters that survived.

### Manifest semantics (one JSON object per line)

| Field | Meaning |
| --- | --- |
| `kind` | `canary`, `decoy` or `meta` (ignored) |
| `type` | `password`, `token`, `authorization`, `cookie`, `email`, `phone`, `card`, `cvv`, `vin`, `vin_maker`, `gps`, `gps_3dec`, `gps_2dec`, `id`, `mqtt_client_id`, `mqtt_username`, `mqtt_password`, `ai` |
| `secret` | exact string that must never be stored |
| `keep` | `[[start,end),…]` positions of `secret` allowed to survive (positional check only) |
| `policy_min` | lowest policy that must mask it (default `lenient`) |
| `flow`, `seq` / `offset` | `"ip:port>ip:port"` and the absolute seq (or stream offset) of `secret[0]` |
| `case`, `split`, `id` | which test case; split position relative to the value start (negative = inside the key); id for reports |
| `value`, `count`, `policy_max` (decoys) | string that must survive; occurrences in the input; highest policy that must keep it (default `strict`) |

Expected masking per policy (rules: same length, `*` for text, digits → `0`
in JSON numbers):

| Canary | lenient | standard | strict |
| --- | --- | --- | --- |
| password, token, Authorization, Cookie / Set-Cookie, e-mail local part, phone, cvv, MQTT client id (`keep` = its maker code) / username / password, driver / user ids | masked | masked | masked |
| card (`secret` = all but the last 4 digits) | masked | masked | masked |
| `vin`: the 14 characters after the maker code | masked | masked | masked |
| `vin_maker`: key context + maker code, e.g. `"vin":"ZQX`, `fleet/ZQX` (`keep` = the context) | kept (not checked) | kept (not checked) | masked |
| `gps`: full 6-decimal coordinate, `keep` = up to the 3rd decimal | masked from the 4th decimal | masked | masked |
| `gps_3dec`: coordinate up to the 3rd decimal, `keep` = up to the 2nd (`policy_min` standard) | kept (not checked) | masked from the 3rd decimal | masked |
| `gps_2dec`: coordinate up to the 2nd decimal (`policy_min` strict) | kept | kept | masked fully |
| `ai`: secret under a key no rule knows (`policy_min` standard) | ML flags only: may leak (not checked) | masked | masked |

| Decoy | lenient | standard | strict |
| --- | --- | --- | --- |
| speed, odometer, ISO timestamps, `Date:` header, `compass=north`, `bypass_valve=open`, `passenger_count=3`, `P0420`, battery temps, rpm, non-Luhn 16-digit counter, firmware version, model name | unchanged | unchanged | unchanged |
| UUID `request_id` (`policy_max` standard) | unchanged | unchanged | may be masked by the lower strict ML threshold |

## gen_canary_pcaps.py

```sh
python3 tools/gen_canary_pcaps.py [--out-dir tests/datasets] [--seed 2026] [--only splits|mqtt|decoys|ai]
```
Byte-identical output for a seed (fixed timestamps). Client `10.0.0.2`,
server `10.0.0.1`, one source port per flow, full handshake + FIN; 16 flows
are open at once so the flow table holds several continuations.

| Dataset | Content |
| --- | --- |
| `canary_splits` | 31 HTTP cases (form `password=` / `passwd=` / `pass=`, query `pwd=` / `token=` / `api_key=` / `secret=` / `session=` / `vin=`, `Authorization: Bearer` + `Basic`, `Cookie`, server `Set-Cookie`, JSON e-mail / phone / card (spaced) / VIN / lat / negative lon / latitude string / password string + number / token / api_key / secret / username / driver_id, free-text phone, form card + cvv, AI `diag_blob` + `x_ctx`), each split across 2 segments at **every** position from inside the key to the end of the value: one flow per position |
| `canary_mqtt` | CONNECT client id / username / password split at every position (from the 2-byte length); PUBLISH topic VIN, payload `lat`, `driver_id`, `bk` split at every position (after a CONNECT); 3 PUBLISH per segment; QoS 1 PUBLISH; one PUBLISH packet split at every byte (incl. the remaining-length varint) with a whole packet before and after it |
| `canary_decoys` | AT-4 decoys over HTTP JSON, form, server answer, MQTT and UDP, plus decoys right after a password / token split at every position (continuation must stop at the end of the value) |
| `canary_ai` | unknown-key secrets (`diag_blob`, `x_ctx`, `bk`, `aux`, `ctx2`, `blobz`, `k9`, `trace_aux`) as base64, base64url, hex 32/40/64, JWT-shaped and mixed tokens, in JSON, form, query, custom header, MQTT and UDP, next to ML decoys; plus one value split at every position |

## pcaplib.py

`read_pcap(path)` / `parse_pcap_bytes(blob)` → `PcapFile(records, linktype,
truncated, error)` (both byte orders, µs and ns magic, link types Ethernet,
raw IPv4, Linux SLL/SLL2); `write_pcap(path, frames)`; `tcp_frame`,
`udp_frame`, `TcpConversation` (handshake / send / server_send / close with
correct checksums); `decode(record)` → `Packet`; `rebuild_streams(records)`
→ `(TcpStream list, UDP Packet list)`, `TcpStream.offset_of(seq)` and
`.window(start, length)` (None if a hole is inside).

## plot_results.py

```sh
.venv/bin/python tools/plot_results.py [--latency-dir results/latency] \
    [--restarts results/fault/restarts.csv] [--out results/plots]
```
Reads the per-run JSON files of `at5_latency.sh` (`scenario`, `run`,
`lat_us.p50/p99/max`), or a CSV with `scenario` + `p50[_us]` / `p99[_us]` /
`max[_us]` columns, and the supervisor log
(`time_iso,restart_no,reason,exit_status,downtime_ms`). Writes
`latency_by_scenario.png` (bar = mean of the runs, whisker = min..max, dots =
runs) and `restart_downtime.png`. With no data it prints what is missing and
writes nothing; it never makes numbers up.

# PrivGate interfaces (the contract every part builds against)

This page fixes the names, flags, files, ports and JSON formats shared by the
PrivGate programs. Change it only together with every program that uses it.

## Processes

| Program | Source | Runs on | Role |
| --- | --- | --- | --- |
| `privgw` | `pkt_gateway/src/` | Pi (QNX), Linux | Capture → L2/L3/L4 threads → rules + ML → rolling clean pcap. The **only** process that ever holds raw data |
| `privgw-sup` | `privgw_sup/src/` | Pi (QNX), Linux | Starts `privgw`, restarts it on exit or after 3 missed 100 ms heartbeats |
| `privgw-web` | `privgw_web/` | Pi (QNX), Linux | Dashboard + JSON API; reads only `/dev/privgw/*` (clean data and numbers) |
| `bench_sink` | `tools/bench_sink.c` | Pi (QNX), Linux | Accepts and discards the simulator's TCP/UDP traffic so connections complete |
| `cpu_hog` | `tools/cpu_hog.c` | Pi (QNX), Linux | CPU load at a chosen priority for the latency scenarios (AT-5) |
| `vehicle_sim.py` | `tools/vehicle_sim.py` | Laptop | Sends MQTT / HTTP / UDP-JSON telemetry with canaries and decoys; serves `GET /raw` |
| `check_leaks.py` | `tools/check_leaks.py` | Laptop / CI | Scans stored pcaps (raw bytes + rebuilt TCP streams + decoded CAN / ISO-TP / J1939 views) for canaries and changed decoys |
| `can_sim.py` | `tools/can_sim.py` | Laptop | Sends the CAN bench bus (SocketCAN, slcan adapter, or an slcan file for `--can-tx`) with a canary manifest |

## Network plan (bench)

| Machine | Address | Ports |
| --- | --- | --- |
| Laptop (simulator) | `10.0.0.2` | `8090` simulator raw view (`GET /raw`, CORS `*`) |
| Pi (QNX 8.0) | `10.0.0.1` | `1883` MQTT sink, `8080` HTTP sink, `5555/udp` telemetry sink, `8088` dashboard |

All addresses are command-line options; nothing is hard-coded except these defaults.

## `privgw` command line

```text
privgw (-i IFNAME | --can SPEC | -r FILE.pcap) [options]
  -i IFNAME            live capture (QNX: /dev/bpf, Linux: AF_PACKET)
  --can SPEC           live CAN capture, SPEC is one of
                         vcan0 | can0        Linux SocketCAN
                         /dev/can1/rx0       QNX CAN driver (can-mcp2515 -m raw)
                         mcp2515:0 | :1      MCP2515 on SPI0 CE0/CE1 (Pi 4 HAT)
                         slcan:/dev/ttyACM0  slcan adapter (QNX: /dev/serusb1)
  --can-bitrate N      CAN bit rate (default 500000)
  --can-osc HZ         MCP2515 crystal (default 16000000)
  --spi-div N          SPI0 clock divider, even 2..65534 (default 64)
  --can-active         allow the controller to ACK (default: listen-only)
  --can-rules FILE     per-id CAN rules, replace the built-in bench rules
  --can-acker N        mcp2515: other HAT channel N ACKs frames (2-node desk bus)
  --can-tx FILE        mcp2515 self-test: other channel sends FILE (slcan
                       lines) in a loop; needs --can-active
  --can-tx-rate N      --can-tx frames per second (default 200)
  -r FILE.pcap         replay a classic pcap (Ethernet or CAN, link type 227)
  --speed max|real     replay pace (default max)
  -o DIR               output folder for clean pcaps (default ./privgw_out)
  -s SIZE              rotate after SIZE bytes, K/M/G suffix (default 8M)
  -k N                 keep the newest N finished files (default 10)
  --policy NAME        lenient | standard | strict (default standard)
  --prio-cap P         capture thread priority   (default 21)
  --prio-pipe P        L2/L3/L4 thread priority  (default 20)
  --prio-wr P          writer thread priority    (default 12)
  --prio-rm P          resource manager priority (default 15)
  --ring N             ring slots, power of two  (default 1024)
  --zero-headers       store with L2-L4 headers zeroed (original mode)
  --no-csum            do not recompute TCP/UDP checksums after masking
  --promisc            put the interface in promiscuous mode
  --dev DIR|none       resource manager mount (QNX default /dev/privgw)
  --state-dir DIR|none mirror stats/recent/policy as plain files
                       (Linux default /tmp/privgw; QNX default none)
  --lat-csv FILE       write per-frame latency samples (ns) on exit
  --duration SEC       stop after SEC seconds (0 = run until signal)
  -q                   quiet
```
All priorities must be 1..63 (NFR-6). On Linux, real-time priorities need
privileges; `privgw` warns and continues with normal scheduling.

With `--can`, the defaults move so a CAN gateway can run next to the Ethernet
one: output `./privgw_can_out`, QNX mount `/dev/privgw_can`, Linux state dir
`/tmp/privgw_can`. Its supervisor then needs its own name:
`privgw-sup --name privgw_sup_can -- privgw --can …` (the child finds it
through the `PRIVGW_SUP_NAME` environment variable). `--zero-headers` is
refused for CAN (exit 2): the 8-byte CAN header is what makes the frame
readable.

CAN output files use link type 227 (`LINKTYPE_CAN_SOCKETCAN`): per frame an
8-byte header (big-endian id with EFF/RTR/ERR flags, length, FD flags) and
the data; 16 bytes per classic frame, 72 per CAN FD frame. Masking keeps the
header and the length.

`--can-rules FILE`, one rule per line, `#` comments
(example: [`tools/can_rules.example`](../tools/can_rules.example)):

```text
<id> [ext|std] safe | gps_e7 | wipe
<id> [ext|std] id | token [start [len]]
```

Output files: `DIR/privgw-YYYYmmdd-HHMMSS-NNNN.pcap`. The file being written
is `….pcap.part` and is renamed when it is closed. On start-up, leftover
`.part` files from a crash are cut back to the last complete record and
renamed. Only sanitized frames are ever written.

## `/dev/privgw/*` (QNX resource manager) and the Linux mirror

| File | Read | Write |
| --- | --- | --- |
| `stats` | one JSON line (below) | – |
| `recent` | one JSON document (below) | – |
| `policy` | `standard\n` | `lenient`, `standard` or `strict` (root only, mode 0644) |
| `clean` | pcap stream: global header, then the last N clean frames, then EOF | – |

On Linux the gateway writes `stats`, `recent` and `policy` into
`--state-dir` every 250 ms (write to temp + rename) and polls `policy` for
changes every 250 ms. `privgw-web --dev DIR` works with either.

### `stats`

```json
{"t":1765090800,"uptime_s":12,"pid":4242,"mode":"live","iface":"genet0",
 "pkts":120344,"bytes":88410213,"drops_bpf":0,"drops_ring":0,
 "rejects":{"l2":3,"l3":11,"l4":0,"decode":2,"trunc":0},
 "masked":{"password":512,"token":498,"email":3,"phone":0,"card":40,"vin":1201,"gps":2402,"id":12,"ai":37},
 "masked_total":4705,"ai_flagged":0,"ml_scored":9001,"wiped":16,"tls_dropped":0,
 "lat_us":{"p50":0.0,"p99":0.0,"max":0.0,"n":0},
 "ml_ns":{"p50":0,"p99":0,"max":0,"n":0},
 "files":{"written":3,"bytes":25165824,"current":"privgw-20261211-101500-0003.pcap.part"},
 "restarts":0,"policy":"standard","model":"logreg-v1 (33 features)"}
```
`lat_us` = time from the capture thread placing a frame in the ring to the
L4 thread finishing it (microseconds, float). `ml_ns` = time of one
`pg_ml_score()` call (nanoseconds). Keys are stable; new keys may be added.

Every `stats` line has `"link":"ethernet"` or `"link":"can"`. A CAN gateway
adds (counts since start; `pkts` counts CAN frames; `masked` uses the same
types: `vin`, `gps`, `id`, `token`):

```json
"link":"can","can":{"frames":4620,"ids_seen":14,"ext":1390,"fd":0,"rtr":0,
 "isotp_msgs":120,"isotp_errors":0,"j1939_tp":30,"masked_bytes":5210,
 "unknown_wiped":0,"malformed":0,"error_frames":0,
 "kinds":{"raw":2900,"isotp":330,"j1939":1390},"listen_only":1}
```
`isotp_errors` = Consecutive Frames wiped because their message was lost,
out of sequence or late; `unknown_wiped` = frames of ids without a rule
wiped under `strict`; `malformed` includes L2 rejects; `listen_only` is 1
(passive), 0 (`--can-active`) or -1 (replay).

### `recent`

```json
{"items":[{"t":1765090800.123,"proto":"MQTT","src":"10.0.0.2:51234","dst":"10.0.0.1:1883",
           "len":143,"masks":3,"ai":1,"policy":"standard",
           "text":"…printable clean payload, max 240 chars, non-printables as '.'…"}],
 "ai_catches":[{"t":1765090800.123,"key":"diag_blob","len":40,"score":0.97,"masked":1}]}
```
At most 20 items and 20 AI catches, newest last. Built from the payload
**after** masking. An AI catch never carries the value. `policy` is the
policy the frame was masked under (the dashboard judges each stored copy by
it, so a policy change does not show the copies made just before it as
leaks).

A CAN item: `proto` is `CAN`, `ISO-TP`, `J1939` or `ERROR` (`/FD` appended
for CAN FD), `src` and `dst` are the id (`0x7E8`, `0x18FEF328`), `len` the
record length, `text` the masked data as hex then `|ascii|`.

## `privgw-sup`

```text
privgw-sup [--hb-ms 100] [--miss 3] [--backoff-ms 200] [--max-restarts 0]
           [--log FILE.csv] -- /path/to/privgw ARGS...
```
Sets `PRIVGW_SUP=1` and `PRIVGW_RESTARTS=<n>` for the child. QNX: the
supervisor `name_attach()`es `privgw_sup` and receives heartbeat pulses
(code `_PULSE_CODE_MINAVAIL+7`, value = sequence). Linux: a socket pair; the
child writes one byte per beat to fd `PRIVGW_HB_FD`. 3 missed beats → `SIGKILL`
+ restart. Every restart is logged as a CSV row:
`time_iso,restart_no,reason(exit|signal|hang),exit_status,downtime_ms`.

## `privgw-web`

```text
privgw-web [-p 8088] [-b 0.0.0.0] [--dev /dev/privgw] [--www DIR]
           [--raw-url http://10.0.0.2:8090/raw]
```
| Route | Answer |
| --- | --- |
| `GET /` | dashboard (`privgw_web/www/index.html` + assets) |
| `GET /api/stats` | contents of `DEV/stats` |
| `GET /api/recent` | contents of `DEV/recent` |
| `GET /api/config` | `{"raw_url":"…"}` so the page knows where the simulator is |
| `POST /api/policy` | body `lenient` / `standard` / `strict` (or `{"policy":"…"}`) → written to `DEV/policy` |

It never reads `DEV/clean` and never serves raw data.

## Simulator raw view (`GET /raw` on the laptop)

`vehicle_sim.py` keeps its last 20 messages and serves them with CORS `*`, so
the dashboard in the browser can show what was sent. The Pi never sees this
request.

```json
{"items":[{"t":1796802374.514,"proto":"UDP","dst":"10.0.0.1:5555","len":283,
  "text":"{\"vin\":\"NWF8UPR424ZA7FUWF\",…",
  "canaries":[{"type":"vin","start":11,"secret":"8UPR424ZA7FUWF","keep":[],"policy_min":"lenient"},
               {"type":"vin_maker","start":1,"secret":"\"vin\":\"NWF","keep":[[0,7]],"policy_min":"strict"}]}]}
```

`start` is the offset of `secret` in `text`, `keep` lists the `[from, to)`
ranges inside `secret` that a policy may leave readable, and `policy_min` is
the lowest policy that must mask it (`lenient`, `standard` or `strict`).
`text` is cut at 240 characters, and canaries that do not fit in it are left
out. A VIN is two canaries: the serial after the maker code, masked from
`lenient` up, and the maker code itself, masked only under `strict`.
The dashboard's leak check applies the same rules as `check_leaks.py`.

## Simulator canary manifest (`--manifest FILE.jsonl`)

One JSON object per line, written by `vehicle_sim.py` and the dataset
generators, read by `check_leaks.py`:

```json
{"kind":"canary","type":"password","secret":"Xq7…","proto":"MQTT"}
{"kind":"canary","type":"vin","secret":"AB4567890123456","shown":"FAKE…","proto":"HTTP"}
{"kind":"decoy","type":"speed","value":"\"speed_kph\":87.4"}
```
`secret` is the exact byte string that must **never** appear in any stored
file (for a VIN: the 14 characters after the maker code; for GPS: the full
precision coordinate; for a card: everything but the last 4 digits).
`value` of a decoy must appear **unchanged** at least once in the output.

CAN manifests (`tools/canlib.py`, `can_sim.py`, `tests/gen_can_datasets.py`)
add `"proto":"CAN"` and the `can_id`; their secrets are searched in decoded
views: each frame's data, every ISO-TP and J1939 transport message
reassembled, and signal text such as `lat=48.1371543` decoded from GNSS
frames (`decode_views()` in `canlib.py`).

## Rules for test data in the repo

Everything is generated and fake. Committed files must not contain strings
that match real provider secret formats (no `AKIA…`/`ASIA…`, `ghp_`/`gho_`/
`github_pat_`, `xoxb-`/`xoxp-`, `sk_live_`, `AIza…`, PEM private keys), so
GitHub push protection never blocks the repo. Such formats may be generated
at run time (in memory or in ignored folders) for ML evaluation. VIN maker
codes are invented (e.g. `ZQX`, `PGV`), never a real manufacturer's.

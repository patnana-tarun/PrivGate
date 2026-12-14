# PrivGate architecture

[Main README](../README.md) | [Interfaces (the contract)](INTERFACES.md) | [Validation](VALIDATION.md) | [Codelab](CODELAB.md)

PrivGate is a passive tap for a vehicle test-bench network. It captures frames, masks personal data in them, and stores only the masked frames. This page explains how the pieces fit, what follows from the design and what is only tested. QNX-only code builds with `qcc` (QNX SDP 8.0) and the Ethernet path has run live on a Raspberry Pi 4 (first run 13 Dec 2026, [results](../results/pi/2026-12-13_first_live_run/leak_check.txt)); most numbers in [VALIDATION.md](VALIDATION.md) still come from the Linux builds of the same code.

![PrivGate architecture: raw Ethernet and CAN traffic, the Privacy Gateway (capture, decode, mask, write), watchdog supervisor, control and stats files, dashboard server, clean logs and dashboard](images/architecture.svg)

PNG for slides and Devpost: [images/architecture.png](images/architecture.png) (3200 × 1800). Names in the code: Privacy Gateway = `privgw`, Watchdog supervisor = `privgw-sup`, Control & stats files = `/dev/privgw`, Dashboard server = `privgw-web`.

## 1. Processes

| Process | Source | Priority | Holds raw data? | Role |
| --- | --- | --- | --- | --- |
| `privgw` | `pkt_gateway/src/` | threads 21 / 20 / 15 / 12 (below) | **Yes, the only one** | Capture, L2/L3/L4 parsing, rules and model, rolling clean pcap, `/dev/privgw/*` |
| `privgw-sup` | `privgw_sup/src/supervisor.c` | SCHED_RR 30 | No | Starts `privgw` with `posix_spawnp`, restarts it on exit, crash or 3 missed heartbeats |
| `privgw-web` | `privgw_web/privgw_web.c` | default 10 | No | Dashboard and JSON API; reads `/dev/privgw/{stats,recent,policy}`; never reads `clean`, never serves raw data |
| `bench_sink` | `tools/bench_sink.c` | normal | n/a | Accepts and discards the simulator's TCP/UDP so connections complete |

The `/dev/privgw/{stats,recent,policy,clean}` files are not a separate process: the resource manager is a thread inside `privgw` (`resmgr_qnx.c`). That is deliberate, so it can read the counters directly, and it only ever sees clean data.

Why separate processes: a crash or hang in the part that parses hostile bytes (`privgw`) cannot take down the supervisor or the dashboard, and the dashboard cannot be tricked into reading raw bytes because it has no path to them.

## 2. Threads inside `privgw`

| Thread | Priority | Does |
| --- | --- | --- |
| capture | 21 | Reads frames from `/dev/bpf` (QNX), `AF_PACKET` (Linux) or a pcap file (replay) and puts each into a free ring slot |
| L2 | 20 | Ethernet header checks |
| L3 | 20 | IPv4 header checks (version, IHL, checksum, length) |
| L4 | 20 | TCP/UDP header, then `pg_sanitize()` (rules + on-device model), then TCP/UDP checksum recompute |
| writer | 12 | Appends the masked frame to the rolling pcap, then **zeroes the slot** |
| main | 20 | Heartbeat every 100 ms, `--state-dir` mirror every 250 ms, signals, summary |
| resource manager | 15 | `dispatch_block` loop for `/dev/privgw/*` |

All are `SCHED_RR` with explicit scheduling (`PTHREAD_EXPLICIT_SCHED`); the range is 1 to 63 and each priority is a command-line option (`--prio-cap`, `--prio-pipe`, `--prio-wr`, `--prio-rm`). The order is deliberate: capture above the pipeline so frames are drained from the kernel first; the writer below so I/O never delays masking; the resource manager below the pipeline so a busy reader cannot delay packet processing; the supervisor above everything so a spinning gateway cannot starve its own watchdog. Whether this ordering helps under CPU load is an **AT-5** question: pending on the Pi.

## 3. The ring and the slot lifecycle

```text
        free                    in use by the pipeline                      free again
  +------------+     +---------+   +----+   +----+   +----+   +--------+   +------------+
  | slot i     | --> | capture | > | L2 | > | L3 | > | L4 | > | writer | > | slot i     |
  | (zeroed)   |     | copies  |   |    |   |    |   |    |   | writes |   | ZEROED     |
  +------------+     | frame in|   +----+   +----+   +----+   | masked,|   +------------+
                     +---------+                              | memset |
                                                              +--------+
```

- 1024 slots of 9216 bytes, allocated and touched once at start-up. Nothing is allocated per packet.
- Each stage has a 64-bit `done` counter that only grows. Stage *k* may work on frame *i* once stage *k-1* has `done > i`. Capture may reuse a slot when `captured - writer.done < N`. Counters use release/acquire atomics, so slot contents travel with them.
- The slot contents are masked **in place** (same length, so TCP, MQTT and JSON framing stay valid and Wireshark still decodes the file).
- After the writer has written the frame, it zeroes the slot. Raw bytes therefore exist only in: ring slots in flight, the live backend's receive buffer (zeroed after its records are copied; the scratch buffer of dropped frames is zeroed too) and the kernel.
- Replay is lossless (capture waits for a free slot). Live capture never blocks: a frame that finds the ring full is dropped and counted (`drops_ring`); kernel drops are `drops_bpf`.

## 4. Fail closed

Stored frames keep their headers. Whatever cannot be inspected safely is wiped in place, same length:

| Situation | What is wiped | Counter |
| --- | --- | --- |
| Fails L2 (not IPv4, shorter than 34 bytes) | everything after the 14-byte Ethernet header (all of it if shorter than 14) | `rejects.l2` |
| Fails L3 (version, IHL, checksum, length) | from the IP header on | `rejects.l3` |
| Fails L4 (ICMP, fragments, bad TCP/UDP header) | everything after the IP header | `rejects.l4` |
| Truncated capture (caplen below wire length, or above 9216) | the payload | `rejects.trunc` |
| `pg_sanitize()` cannot decode (for example malformed MQTT) | the payload | `rejects.decode` |
| TLS under `strict` | the payload | `tls_dropped` |
| Always | bytes after the IP packet (Ethernet padding and trailers) | none |
| `--zero-headers` | also zeroes L2 to L4 headers (original batch mode behaviour) | none |
| `privgw` is killed | `.part` file holds only complete masked records, plus possibly one torn record that the next start cuts off | `restarts` |
| Disk full | the record is cut back to the last complete one, a new file is tried after 1 s | `write_errors` |

## 5. Policies

Selected with `--policy`, or at run time by writing to `/dev/privgw/policy` (root only) or from the dashboard. A change takes effect on the next frame.

| Field | `lenient` | `standard` (default) | `strict` |
| --- | --- | --- | --- |
| Passwords, tokens, e-mail, phone, card, ids | masked | masked | masked |
| VIN | keep 3-character maker code | keep 3-character maker code | mask all |
| GPS | keep 3 decimals | keep 2 decimals | mask all digits |
| Model-detected secrets | flag only (threshold 0.50) | mask at 0.50 | mask at 0.30 |
| TLS payload | kept | kept | wiped |

Source: `common/pg_policy.c`. Thresholds trade recall for false positives; the measured trade-off is in [ML_MODEL.md](ML_MODEL.md) section 8.

## 6. Trust boundary

```text
 UNTRUSTED / RAW                     |  TRUSTED SIDE: clean data and numbers only
                                     |
 laptop simulator ---> kernel ---> privgw  -------------> clean pcap files
 (fake fleet)         (bpf buffer)  (ring slots,          /dev/privgw/{stats,recent,
                                     zeroed after use)     policy,clean}
                                         ^                       |
                      privgw-sup  <------+ pulses only            v
                      (no packets)                          privgw-web  ----> browser
```

| Rule | How it is enforced |
| --- | --- |
| Only `privgw` ever holds raw payload bytes | Only `privgw` opens the capture device; files, the clean tap, `recent` and the JSON only receive masked data |
| An AI catch never carries the value | It carries the key name, value length and score |
| The dashboard has no route to raw data | `privgw-web` reads only `stats`, `recent` and `policy`; its `/raw` panel is fetched by the browser from the simulator, not served by the Pi |
| Policy writes need root | Mode 0644 with owner root; a non-root `open(O_WRONLY)` fails with `EACCES` through `iofunc_open_default` (QNX, to be confirmed on the Pi by AT-8). The dashboard server also rejects cross-origin POSTs (tested) |
| The tap cannot transmit | The gateway only reads from the capture device; it has no send path |
| Dashboard is for the bench network only | Bind it to the bench address with `-b`; there is no authentication |

## 7. Design decisions

| Decision | Chosen | Why | Cost |
| --- | --- | --- | --- |
| Tap, not in-line | Passive capture | It cannot break the vehicle network, and it is simple to reason about | It cannot block a packet; it only stores a clean copy |
| Mask in place, same length | Replace bytes with `*` | Framing and checksums stay valid; Wireshark still decodes | Length reveals value length |
| Recompute TCP/UDP checksum after masking | On by default (`--no-csum` turns it off) | Wireshark does not flag every masked packet as corrupt | A little work per masked frame |
| Fail closed | Wipe what cannot be inspected | A parser bug should lose data, not leak it | Some harmless frames are wiped |
| Fixed ring, no allocation per packet | 1024 slots allocated at start | Predictable latency and memory (13 MB RSS in replay on the laptop) | Frames dropped, and counted, when the ring is full in live mode |
| Separate supervisor process | `privgw-sup` | A hung or crashed gateway is restarted by something that never parses packets | One more process |
| Heartbeat is a pulse, sent only when every stage moved | `MsgSendPulse` | Non-blocking, so a slow supervisor cannot slow the gateway; a stuck stage stops the beats | Needs a 250 ms stall rule so an idle stage is not mistaken for a stuck one |
| Resource manager instead of a socket | `/dev/privgw/*` files | `cat`, `tcpdump -r`, `echo strict >` work with no client library | QNX-specific, so Linux uses a mirror directory |
| Model: logistic regression, 33 features, exported to C | Linear | Held-out families favoured it over depth-2 polynomial and a small MLP; 631 ns median per call on the laptop; no runtime library | Weaker on short or wordy passwords |
| Rules first, model for the rest | Model sees only values the rules did not mask | Known keys are handled exactly; the model covers unknown ones | Model false positives mask harmless values (same length) |
| Continuation across TCP segments | 1024-slot flow table, in-order segments | Catches a secret cut at a segment boundary (1,340 split positions tested) | No full reassembly; gaps reset the state |
| Priorities as options | `--prio-*`, 1 to 63 | The latency experiment (AT-5) needs to change them | None |

## 8. Heartbeat and restart timing

```text
time ->   0     100    200    300    400    500    600    700    800    900   1000 ms

privgw    beat   beat   beat   X kill -9
                                | (crash, or SIGSTOP, or a stuck stage: beats stop)
privgw-sup  tick    tick    tick    tick    tick    tick    tick    tick
                                |       |
                                |       +- SIGCHLD wakes MsgReceive (EINTR): waitpid sees
                                |          the death at once   [reason: exit / signal]
                                |
                                +- hang case: no beat in 3 periods in a row
                                   -> SIGKILL                  [reason: hang]

                                        | backoff (default 200 ms)
                                        |------------------->| posix_spawnp, new privgw
                                                              | name_open + first beat
                                                              v
                                        downtime = detection -> first beat of the new gateway
                                        (CSV row: time_iso, restart_no, reason, exit_status, downtime_ms)
```

- Beat period 100 ms (`--hb-ms`), 3 misses (`--miss`), backoff 200 ms (`--backoff-ms`), start-up grace 5 s (`--grace-ms`). The backoff doubles up to 5 s while the gateway dies before its first beat, and goes back to the base value after a healthy start.
- The gateway beats only while all five stages moved in the last 250 ms, so `kill -STOP`, a deadlock and an endless loop all end in a restart. `kill -USR1 <pid>` is a test hook that hangs the L4 thread for 3 s.
- Measured on the laptop with the Linux build (socket pair instead of pulses, same logic): 10 of 10 `kill -9` and 10 of 10 `kill -STOP` recovered, max downtime about 200 ms, which is the default backoff plus start-up. The QNX pulse path is **pending** (Pi, AT-6).
- Frames sent while the gateway is down are not captured. They are not stored raw anywhere, so a restart loses data but does not leak it.

## 9. CAN bus

`privgw --can SPEC` runs the same five threads, ring, writer, supervisor heartbeat and `/dev/privgw_can/*` files; only the capture backend and the L4 step differ. Each frame travels as a `LINKTYPE_CAN_SOCKETCAN` (227) record: an 8-byte header (big-endian id with EFF/RTR/ERR flags, length, FD flags) and the data, 16 bytes per classic frame and 72 per CAN FD frame.

| Thread | On CAN |
| --- | --- |
| capture | One of four backends ([`capture_can.c`](../pkt_gateway/src/capture_can.c) chooses): `mcp2515:N` drives the Pi 4 HAT's MCP2515 over SPI0 itself ([`capture_mcp2515.c`](../pkt_gateway/src/capture_mcp2515.c)); `/dev/canN/rx0` reads the QNX CAN driver with `devctl` ([`capture_qnxcan.c`](../pkt_gateway/src/capture_qnxcan.c)); `vcan0` / `can0` reads Linux SocketCAN ([`capture_socketcan.c`](../pkt_gateway/src/capture_socketcan.c)); `slcan:TTY` reads a USB-CAN adapter |
| L2 | `pg_can_parse()`: a malformed record (too short, length > 8 without the FD flag, invalid FD length, CAN XL, reserved byte set) keeps its header and loses its data |
| L3 | skipped |
| L4 | `pg_can_sanitize()` ([`common/pg_can.c`](../common/pg_can.c)): masks in place, same length, header never touched |
| writer | unchanged; the pcap global header carries link type 227 |

What `pg_can_sanitize()` decides, in order:

1. Error and remote frames: no data, kept.
2. A rule for the id (`--can-rules` or the built-in bench rules): `safe`, `gps_e7` (two int32 1e-7 degree values, precision cut by the policy), `id` (`*`), `token` (0), `wipe`.
3. Diagnostic ids (11-bit 0x700 to 0x7FF, 29-bit 0x18DA / 0x18DB): ISO-TP. The service bytes of the Single or First Frame decide a mask plan for the whole message (OBD-II `49 02` VIN, UDS `62 F1 90` / `2E F1 90` VIN, UDS SecurityAccess seed `67 odd` and key `27 even`); each Consecutive Frame is masked at its offset as it passes, so the in-order pipeline never reaches back to an earlier frame. A Consecutive Frame without its message (lost First Frame, wrong sequence number, more than 1 s gap) is wiped: fail closed. 64 messages in flight, least recently used evicted.
4. Other 29-bit ids: J1939. PGN 65267 Vehicle Position (lat/lon cut to the policy's precision, `strict`: "not available"), transport sessions (TP.CM BAM / RTS, TP.DT) carrying PGN 65260 VIN or 65131 driver id are masked across their data frames; a TP.DT without its TP.CM is wiped.
5. Anything else: kept under `lenient` / `standard`; **wiped under `strict`** (`can_unknown_wipe`), so `strict` is an allow-list of known ids.

Bytes after the frame's length are zeroed.

Passive on the bus. A CAN frame needs one ACK from any other node; a listening node never ACKs and never sends error frames. The MCP2515 backend puts the controller in **listen-only mode** (REQOP 011) and never transmits. Two bench set-ups need an extra node, and both use the HAT's second MCP2515, never the capture chip: `--can-acker N` puts the other channel in normal mode only to ACK (a laptop USB-CAN adapter as the only sender), and `--can-tx FILE --can-active` makes the other channel play a recorded bus into the capture channel for a Pi-only self-test. The QNX `can-mcp2515` driver has no listen-only mode, so the `/dev/canN/rx0` path is **not** passive and is meant for a bench bus only.

MCP2515 timing. The bit time is derived from the crystal and rate (`mcp2515_bit_timing()` in [`mcp2515.h`](../pkt_gateway/src/mcp2515.h), unit-tested: 16 MHz at 500 kbit/s gives CNF1..3 = 00 AC 03, 16 time quanta, 75 % sample point). SPI0 runs polled at 500 MHz / `--spi-div` (default 64, 7.8 MHz); after a frame the capture thread keeps polling for 2 ms, then sleeps 200 µs between polls. At 500 kbit/s a frame takes at least about 94 µs and the chip holds two, so a busy bus can overflow the receive buffers; overflows are read from `EFLG` and counted as drops.

| CAN decision | Chosen | Why | Cost |
| --- | --- | --- | --- |
| Own MCP2515 driver in `privgw` | Register access to SPI0 and GPIO | Listen-only mode (the QNX sample driver has none), no extra process, same code on QNX and Pi OS | Must not share SPI0 with another driver; polled, not interrupt-driven |
| Mask per frame, plan from the first frame | ISO-TP and J1939 state machines | No buffering, so latency stays per frame | A message whose first frame was lost cannot be inspected and is wiped |
| Rules per id, allow-list under `strict` | `--can-rules`, `can_unknown_wipe` | Proprietary signals are not self-describing; unknown data is not stored under `strict` | Needs a rule file per vehicle (or a DBC import, not built) |

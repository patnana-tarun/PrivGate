# PrivGate architecture

[Main README](../README.md) · [Interfaces (the contract)](INTERFACES.md) · [Validation](VALIDATION.md) · [Codelab](CODELAB.md)

PrivGate is a passive tap for a vehicle test-bench network. It captures frames, masks personal data in them, and stores only the masked frames. This page explains how the pieces fit, what follows from the design and what is only tested. QNX-only code has not been compiled yet (no SDP on the development laptop); the Linux builds of the same code are what the numbers in [VALIDATION.md](VALIDATION.md) come from.

![Architecture](images/architecture.svg)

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

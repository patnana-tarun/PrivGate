# pkt_gateway/: `privgw`, the streaming privacy gateway

`privgw` captures Ethernet frames (live from `/dev/bpf` on QNX, `AF_PACKET` on
Linux, or replayed from a pcap), checks each layer, masks personal data with
the rules engine and the on-device model, and writes **only sanitized frames**
to rolling pcap files. It is the only PrivGate process that ever holds raw data.
The command line, the JSON formats and the file names are fixed in
[docs/INTERFACES.md](../docs/INTERFACES.md).

```sh
make host                                            # build/host/privgw (Linux)
build/host/privgw -r tests/datasets/secrets.pcap -o out --policy strict
make                                                 # build/privgw (QNX, aarch64le)
privgw-sup -- privgw -i genet0 -o /data/privgw -s 8M -k 10   # on the Pi, as root
```

## Code tour

| File | What it does |
| --- | --- |
| `privgw.c` | Options, start-up, main loop (heartbeat, `--state-dir` mirror, `--duration`), signals, drain + summary, `--lat-csv` |
| `gw_pipeline.c` | The ring and the 5 persistent threads; fail-closed wiping; TCP/UDP checksum recompute; thread priorities |
| `gw_state.c` | `gw_*` API of `gw_api.h`: stats / recent / policy JSON, clean-stream tap, Linux mirror files |
| `pcap_roll.c/.h` | Rolling writer: `.part` → `.pcap`, rotate at `-s`, keep newest `-k`, crash recovery, disk-full handling |
| `capture.h` | One interface for every frame source |
| `capture_replay.c` | Classic pcap (both byte orders, µs/ns), `--speed max\|real`, lossless |
| `capture_linux.c` | Live capture on Linux (`AF_PACKET`), loopback duplicates skipped, `PACKET_STATISTICS` drops |
| `capture_bpf.c` | Live capture on QNX 8.0 io-sock (`/dev/bpf`, FreeBSD semantics), `BIOCGSTATS` drops |
| `capture_can.c` | `--can SPEC` dispatcher, CAN record builder, slcan (Lawicel) adapter backend |
| `capture_mcp2515.c`, `mcp2515.h` | Own MCP2515 driver for the Pi 4's SPI0 (BCM2711 registers, QNX `mmap_device_memory` / Linux `/dev/mem`): bit timing, listen-only mode, RX buffers, overflow drops, `--can-acker`, `--can-tx` self-test; refuses any board that is not a Pi 4 |
| `capture_socketcan.c` | Linux SocketCAN (`CAN_RAW`, CAN FD, error frames, kernel drop counter) |
| `capture_qnxcan.c` | QNX CAN driver `/dev/canN/rx0` (`devctl` raw frames); not passive, see the README's limits |
| `gw_internal.h` | Private shared types: config, ring slot, stage, counters |
| `gw_api.h` | Contract with the QNX service modules (read-only for the core) |
| `resmgr_qnx.c`, `heartbeat_client.c` | `/dev/privgw/*` and the supervisor heartbeat (QNX services work package) |
| `svc_stubs.c` | Weak fall-backs for `pg_resmgr_*` / `pg_hb_*`, replaced by the real ones when linked |

Shared code from `common/`: `pkt_layers.c` (`layer2/3/4_parse`, reused from the
batch sanitizer), `pg_rules.c` (`pg_sanitize`), `pg_ml.c`, `pg_policy.c`, `pg_lat.c`.

## Threads and priorities

```text
              prio 21           prio 20      prio 20      prio 20                    prio 12
 /dev/bpf  +-----------+     +--------+   +--------+   +----------------------+   +-----------+   privgw-*.pcap.part
 AF_PACKET-|  capture  |---->|   L2   |-->|   L3   |-->|  L4 + rules + ML     |-->|  writer   |-->  -> .pcap (rename)
 pcap file +-----------+     |Ethernet|   |  IPv4  |   | pg_sanitize(), csum  |   | zero slot |
                 ^           +--------+   +--------+   +----------------------+   +-----+-----+
                 |                 fixed ring of N slots (default 1024 x 9216 B)        |
                 +------------------------- free slots <---------------------------------+
                                                                                        |
 main thread (prio 20): every 100 ms heartbeat to privgw-sup ONLY if all 5 stages      v
   moved in the last 250 ms; every 250 ms --state-dir mirror           clean tap (last 256 frames)
 resource manager thread (prio 15, resmgr_qnx.c): /dev/privgw/{stats,recent,policy,clean}
```

All priorities are options (`--prio-cap/pipe/wr/rm`, 1..63, NFR-6) and are set
with `PTHREAD_EXPLICIT_SCHED` + `SCHED_RR`. If the OS refuses (Linux without
root), `privgw` prints one warning and continues with normal scheduling.

## Ring and synchronisation (FR-3)

* Slots are allocated and touched once at start-up; nothing is allocated per
  packet. Each slot holds the frame (`MAX_FRAME_BYTES` = 9216), lengths,
  timestamps, the decoded layers and the verdict.
* Every stage has a 64-bit `done` counter that only grows. Stage *k* may work
  on frame *i* when stage *k-1* has `done > i`; the capture thread may reuse a
  slot when `captured - writer.done < N`. Counters are published with
  release/acquire atomics, so the slot contents travel with them.
* A stage with nothing to do sleeps on its own condition variable for at most
  100 ms, then bumps its `alive` counter. A stage that is busy also bumps it
  per frame. The main loop pauses the heartbeat if a stage has not moved for
  250 ms (a really stuck stage), so `privgw-sup` restarts it after 3 misses.
  `kill -USR1 <pid>` makes the L4 thread hang for 3 s to demonstrate this.
* Replay is lossless (capture waits for a free slot). Live capture never
  blocks: a frame that finds the ring full is dropped and counted in
  `drops_ring`; kernel drops are `drops_bpf`. `--replay-lossy` makes replay
  behave like live capture (used by the ring-overflow test).

## Fail closed (FR-4) and where raw data lives (FR-16)

Stored frames keep their headers (Wireshark-ready). Whatever cannot be
inspected safely is wiped in place, same length:

| Frame | Wiped |
| --- | --- |
| fails L2 (not IPv4, shorter than 34 bytes) | everything after the 14-byte Ethernet header (all of it if < 14) |
| fails L3 (version, IHL, checksum, length) | from the IP header on |
| fails L4 (ICMP, fragments, bad TCP/UDP header) | everything after the IP header |
| truncated (caplen < wire length, or > 9216 bytes) | the payload (`rejects.trunc`) |
| `pg_sanitize()` returns `wipe` (undecodable, TLS under strict) | the payload (`rejects.decode` / `tls_dropped`) |
| always | bytes after the IP packet (Ethernet padding / trailer) |

`--zero-headers` also zeroes the L2-L4 headers (rejected frames: the whole
frame), like the original batch mode. After masking, the TCP/UDP checksum is
recomputed when the payload changed (`--no-csum` turns it off; a UDP checksum
of 0 stays 0).

Raw bytes exist only in: the ring slots (zeroed by the writer right after the
frame is written), the live backend's receive buffer (bpf read buffer zeroed
after its records are copied; dropped frames' scratch buffer zeroed), and the
kernel. Files, the clean tap, `recent` and the JSON only ever see masked data;
an AI catch carries the key name, value length and score, never the value.
After `kill -9` the `.part` file holds only complete sanitized records plus
possibly one torn record, which the next start cuts off.

## Output files (FR-11)

`DIR/privgw-YYYYmmdd-HHMMSS-NNNN.pcap`, classic pcap, µs, Ethernet. `NNNN`
continues from the highest number in `DIR`, so restarts never reuse a name and
"newest" does not depend on the clock (the Pi has no RTC). Records are
buffered (256 KB) and flushed when the pipeline is idle or every 200 ms. A
failed write (disk full) is cut back to the last complete record, counted in
`write_errors`, and a new file is tried after 1 s.

## Stats, latency, policy

* `stats`: one JSON line with the keys of INTERFACES.md, plus `frames_out`,
  `write_errors`, `ring`, `ring_used`. `lat_us` = capture thread enqueue → L4
  done; `ml_ns` = one `pg_ml_score()` call (histograms from `pg_lat.c`).
* `--lat-csv FILE`: exact per-frame samples (`frame_no,lat_ns`, up to 2 M,
  pre-allocated), written on exit.
* Policy: `--policy`, `/dev/privgw/policy` (QNX) or `--state-dir/policy`
  (Linux, polled every 250 ms); takes effect for the next frame.

## Tests

```sh
make host-test-stream     # tests/test_stream.sh: every pcap x policy, fail-closed re-check,
                          # checksums, rotation, .part recovery, ring overflow, SIGTERM,
                          # policy switch, live AF_PACKET capture in `unshare -rn`
make host-test-lat        # pg_lat percentiles vs sorted reference
make tsan-test            # stream test under ThreadSanitizer
make host-test-can        # CAN: unit + fuzz + tests/test_can_stream.sh (replay, live slcan, vcan0)
tools/golden.sh --check   # AT-1: outputs match tests/golden/replay.sha256
tools/golden.sh --update  # after an intended rules / model change
```

## On the Pi (QNX 8.0)

```sh
ifconfig                                   # interface name (Pi 4: genet0)
./privgw -r /tmp/secrets.pcap -o /tmp/out -q && ls /tmp/out     # replay first
./privgw -i genet0 -o /data/privgw --duration 30                  # live, as root
cat /dev/privgw/stats; echo strict > /dev/privgw/policy
```
If `/dev/bpf` cannot be opened, the message says why (root, io-sock); the
fallback is `tcpdump -w` + replay (Part 9 of the project document).

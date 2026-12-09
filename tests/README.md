# tests/: Laptop tests and capture makers

[Main README](../README.md)

**Why this folder exists:** to check the packet logic and the shared memory **on any Linux laptop**, without QNX or a Pi, and to (re)create every demo capture.

| File | What it is | How to use it |
| --- | --- | --- |
| `test_pipeline.c` | Runs the server's 3 layer threads + sanitizer on a capture, without QNX messages, and checks the result | `make host-test`, then `build/test_pipeline <capture> [packet_no] [fault_count]` |
| `test_stats.c` | Tests the shared-memory statistics between separate processes | part of `make host-test` |
| `sample.pcap` | 12 made-up packets with a login, cookies, Basic auth, e-mail, card number | used by `make host-test` |
| `gen_sample_pcap.py` | Writes `sample.pcap` | `python3 tests/gen_sample_pcap.py tests/sample.pcap` |
| `gen_datasets.py` | Writes `datasets/secrets.pcap`, `malformed.pcap`, `bulk.pcap` | `python3 tests/gen_datasets.py` |
| `test_can.c` | CAN sanitizer unit tests (record header, ISO-TP / UDS / OBD-II / J1939 masking, rules, strict allow-list), MCP2515 bit timing and RX decoding, slcan parsing, 200,000 random records; with `-DPG_LIBFUZZER` a libFuzzer target (CI) | `make host-test-can` |
| `test_can_stream.sh` | `privgw` on CAN: replay `datasets/can_*.pcap` × 3 policies + `check_leaks.py`, strict allow-list, malformed records, `--zero-headers` refused, mcp2515 refused off a Pi 4, live capture through a fake slcan adapter on a pseudo-terminal, live `vcan0` if it is up | `make host-test-can` |
| `gen_can_datasets.py` | Writes `datasets/can_bench.pcap/.jsonl/.slcan` and `datasets/can_edge.pcap/.jsonl` | `python3 tests/gen_can_datasets.py` (`make can-data`) |
| `capture_loopback.sh` | Records a **real** capture with `curl` and fake secrets on `lo` | `sh tests/capture_loopback.sh [output.pcap]` |
| [`datasets/`](datasets/README.md) | The demo captures | see its README |

Only Python's standard library is needed. `capture_loopback.sh` also needs `curl`, `nc` and `dumpcap` (Wireshark), with your user in the `wireshark` group.

---

## What `test_pipeline` checks

For every frame of the batch:
1. The reject list and the frame's status agree.
2. Every header byte of the frame is `00`.
3. A rejected frame has **nothing** left after its headers (fail closed).
4. An accepted frame had at least 42 header bytes zeroed (14 + 20 + 8).
5. Every frame whose checksum it broke on purpose was rejected as `bad IP checksum`.

It ends with `[test] ALL CHECKS PASSED` (exit code 0) or `SOME CHECKS FAILED` (exit code 1), and writes `/tmp/test_stripped.pcap` and `/tmp/test_masked.pcap`.

## What `test_stats` checks

1. One process creates the object and writes a value.
2. A separate process opens it and reads the value back.
3. Two processes each add 1 to a counter 100,000 times under the process-shared mutex: the total must be exactly **200,000** (no lost updates).
4. After `stats_destroy()` the object can no longer be opened.

## Re-create the captures

```sh
python3 tests/gen_sample_pcap.py tests/sample.pcap
python3 tests/gen_datasets.py                       # secrets, malformed, bulk
sh tests/capture_loopback.sh                        # real_loopback.pcap
# the web captures: see demo_web/README.md and demo_store/README.md
make examples                                       # refresh the outputs in examples/
```
The generators write exactly the same packets every time (only the timestamps change). Recorded captures will differ in times, ports and packet numbers.

---

**Next:** [datasets/README.md](datasets/README.md)

# PrivGate validation

[Main README](../README.md) | [Architecture](ARCHITECTURE.md) | [ML model](ML_MODEL.md) | [Pi to-do list](hackathon/TEAM_TODO.md)

This page lists the twelve acceptance tests (AT-1 to AT-12), their status and only real numbers. A test marked **pending** has not been run; its row says where and how to run it. The first Raspberry Pi run (Pi 4, QNX 8.0.0, 13 Dec 2026) is in [results/pi/2026-12-13_first_live_run](../results/pi/2026-12-13_first_live_run/leak_check.txt): live capture on `genet0`, 4,731 frames, 0 drops, 0 of 6,319 canaries leaked, 0 of 94 decoys changed; on 14 Dec 2026 the strict-policy canary run and a first kill and hang test followed on the same Pi (AT-3, AT-6 below); the other Pi rows are still pending. All QNX-only code (`capture_bpf.c`, `resmgr_qnx.c`, `supervisor.c` pulse path, `heartbeat_client.c`, and for CAN `capture_qnxcan.c` and the QNX branch of `capture_mcp2515.c`) builds with `qcc` from QNX SDP 8.0 without warnings; the CAN paths have not run on QNX yet. The MCP2515 driver's Linux branch compiles and its bit-timing and frame-decoding math is unit-tested, but it has not yet talked to a real chip.

**API check without the SDP (9 Dec 2026).** Every QNX call in those files was compared with the QNX 8.0 library reference, then the files were compiled with `gcc -Wall -Wextra` against stub headers that declare the documented QNX 8.0 signatures. This is a check of API shape, **not** a `qcc` build. It found and fixed two misuses: `iofunc_read_verify()` / `iofunc_write_verify()` were passed the extended OCB instead of `&ocb->hdr` (`resmgr_qnx.c`), and the supervisor called `TimerTimeout()` with a zero timeout where the documented non-blocking form is a NULL timeout (`supervisor.c`). The first real `qcc` build on the Pi stays the deciding test.

## Status at a glance

| ID | Test | Status | Numbers (laptop unless stated) |
| --- | --- | --- | --- |
| AT-1 | Replay all repo pcaps through the stream pipeline | **Partly done.** Linux: pass. QNX: pending. MQTTset: planned, not used | `make host-test-stream`: 63 passed, 0 failed (9 Dec 2026); also clean under TSan and ASan/UBSan. Replay: about 150,000 frames in 0.7 s, 13 MB RSS |
| AT-2 | Live capture on the Pi, 10,000 numbered packets | pending (run on the Pi, see TEAM_TODO Part 7) | none yet |
| AT-3 | Canaries: every rule, every split position, 0 found in stored files | **Pass (laptop replay). Pi 4: pass (standard and strict live runs)** | rules engine: 1,340 split positions pass in the unit test. End to end: 0 of 32,993 canary checks leaked, 0 of 68 decoy checks changed, 4 datasets × 3 policies (table below). Pi 4, live: standard 0 of 6,319 leaked (13 Dec, [first live run](../results/pi/2026-12-13_first_live_run/leak_check.txt)); strict 0 of 16,318 leaked, 0 of 95 decoys changed after 5 leaks found by our own probes were fixed (14 Dec, [strict edge cases](../results/pi/2026-12-14_strict_edge_cases/NOTES.md)) |
| AT-4 | Decoys unchanged | Pass in every end-to-end run so far | 0 decoys changed in all 12 end-to-end runs of the last `make host-test` (6 of the runs contain decoys, 4 to 18 each) |
| AT-5 | Latency under CPU load (scenarios A to D) | pending (run on the Pi, see TEAM_TODO Part 7) | none yet |
| AT-6 | Fault injection: 10x `kill -9`, 10x `kill -STOP` | **Linux build: pass. QNX: partial** (5 + 5 faults on the Pi 4; the full 10 + 10 run is pending, see TEAM_TODO Part 7) | Linux: 20 of 20 recovered; max downtime 202 ms with the default 200 ms backoff (about 203 ms in an earlier run). Pi 4, QNX 8.0 (14 Dec): 5 of 5 `kill -9` recovered in 371–592 ms, 5 of 5 hangs (`kill -USR1`) in 417–422 ms ([video takes](../results/pi/2026-12-14_video_takes/NOTES.md)). Ring flood and disk full: pending on the Pi |
| AT-7 | Model: held-out families, public benchmark, C vs Python parity | Pass on the laptop; SecretBench not used | parity 10,000 of 10,000 at thresholds 0.30 and 0.50 (max probability difference 0). 631 ns median per call (663 ns in a re-run today). Held-out families at 0.50: recall 0.928, FPR 0.061. CredData (partial, out of domain): precision 0.808, recall 0.405, FPR 0.151 at 0.50 |
| AT-8 | Resource manager: `cat`, `tcpdump -r`, policy change, non-root write refused | pending (run on the Pi, see TEAM_TODO Part 7) | dashboard server (reads the same files through a mirror folder): 38 checks pass on the laptop |
| AT-9 | Soak, 2 hours at demo rate | pending (run on the Pi, see TEAM_TODO Part 7) | none yet |
| AT-10 | Fresh-eyes build by someone outside the team | pending (needs a person) | none yet |
| AT-12 | CAN bus: replay, live capture, Pi 4 + CAN HAT | **Laptop: pass. Pi 4: pending** (TEAM_TODO Part 7b) | `make host-test-can`: unit tests (header parsing, ISO-TP / UDS / OBD-II / J1939 masking, rules, MCP2515 bit timing, slcan) + 200,000 random records, header and length never changed. Replay of `can_bench` (462 frames) and `can_edge` (35 frames: lost, out-of-order and late ISO-TP frames, malformed records) × 3 policies: **0 of 732 canary checks leaked, 0 of 25 decoy checks changed**; live capture through a simulated slcan adapter on a pseudo-terminal: 462 of 462 frames, 0 of 231 canaries leaked |
| AT-11 | Red team, 1 hour per person | **Round 1 done (automated review, 9 Dec)**; human round pending | 48 attacks on the rules engine + model (standard policy): **22 of 48 masked before, 38 of 48 after**; 16 leak classes fixed with regression tests, 10 documented as limits. Full list: [results/redteam.md](../results/redteam.md). Team members and volunteers still get their hour |

## What `make host-test` reports today

Run on the laptop described below, with the leak-fix pass on the rules engine still in progress. `make host-test` **fails**, and only in `host-test-e2e`; every other target passes. The run was repeated with `make -k host-test` so the later targets were also executed.

| Target | Result |
| --- | --- |
| batch layers and statistics (`test`, `stats-test`) | ALL CHECKS PASSED |
| `host-test-e2e` (replay of every canary dataset under every policy, then `check_leaks.py`) | 12 of 12 dataset runs pass: 0 leaks, 0 decoys changed (table below). Before the leak fix: 8 of 12 failed |
| `host-test-stream` | 63 passed, 0 failed |
| latency histogram test | ALL CHECKS PASSED |
| `host-test-ml` (parity and sanity) | PASS: 10,000 samples, agree 100.00 % |
| `host-test-rules` | ALL CHECKS PASSED |
| `host-test-fuzz` | 200,000 iterations, 145,016 fields masked, 52,027 wipes, 0 failures |
| `host-test-supervisor` | ALL CHECKS PASSED: 10x `kill -9` and 10x `kill -STOP` recovered, max downtime 202 ms |
| `host-test-web` | ALL CHECKS PASSED |
| `host-test-can` | ALL CHECKS PASSED (unit + 200,000 fuzz records); CAN stream test 21 passed, 0 failed (vcan0 section skipped where no vcan module is loaded) |

End-to-end detail, before and after the leak fix (canaries are fake secrets that must never appear in a stored file; decoys are harmless look-alikes that must stay unchanged):

| Policy | Dataset | Canaries | Leaked before fix | Leaked after fix | Decoys changed after fix | Result after fix |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| lenient | canary_ai | 12 | 0 | 0 | 0 of 7 | OK |
| lenient | canary_decoys | 72 | 0 | 0 | 0 of 18 | OK |
| lenient | canary_mqtt | 6,496 | 52 | 0 | 0 | OK |
| lenient | canary_splits | 1,187 | 12 | 0 | 0 | OK |
| standard | canary_ai | 129 | 39 | 0 | 0 of 7 | OK |
| standard | canary_decoys | 78 | 0 | 0 | 0 of 18 | OK |
| standard | canary_mqtt | 9,208 | 207 | 0 | 0 | OK |
| standard | canary_splits | 1,335 | 90 | 0 | 0 | OK |
| strict | canary_ai | 137 | 39 | 0 | 0 of 4 | OK |
| strict | canary_decoys | 88 | 0 | 0 | 0 of 14 | OK |
| strict | canary_mqtt | 12,824 | 264 | 0 | 0 | OK |
| strict | canary_splits | 1,427 | 90 | 0 | 0 | OK |

The "before" column was measured while the leak fix was in progress. After the fix (`make host-test-e2e`, also under ASan/UBSan via `make sanitize-test`): **0 leaks and 0 changed decoys in all 12 runs.**

Any leak that remains after the fix will be listed under Limits in the README with its test case. We do not hide it.

## Failures found and fixed

Every failure below was found by our own tests or by review, then turned into a test case.

| What failed | Effect | Fix |
| --- | --- | --- |
| HTML `input` field values | The value of an HTML `input` field leaked into a stored file | Fixed in the rules engine; regression test added |
| MQTT topic VIN whose maker code contains the letter Q | The VIN leaked | Fixed; test cases use the invented maker code `ZQX` (`tests/test_rules.c`) |
| Hex-encoded AI secrets | Secrets written as hex strings leaked | Fixed; covered by the canary datasets |
| UUID decoys masked | A harmless `request_id` UUID was masked (false positive, would damage a log) | Fixed; UUIDs are decoys that must stay unchanged, and 0 decoys are changed in the end-to-end runs |
| Device name false positive | The model scored `device=bench-07` at 0.689 and masked it under `standard` | New training family `device_name`; score now 0.378, still masked under `strict` (0.30). Overall held-out recall and FPR did not get worse (0.9273 / 0.0620 before, 0.9284 / 0.0613 after, at 0.50). Details: [ML_MODEL.md](ML_MODEL.md) section 5.3. One side effect: the `signal_dump` decoy family got worse (FPR 0.20 to 0.28) |
| CAN GPS canaries could hide a leak | The first CAN manifest stored GPS canaries rounded to 6 decimals, so a stored value with 7 decimals did not match and a leak would have gone unseen | Canaries are now the 7-decimal text truncated by one digit; `check_leaks.py` reports all 231 + 13 canaries as leaked in the raw captures (test in `tests/test_can_stream.sh`) |
| pcap link type with FCS bits | A pcap header link type carrying FCS information in its upper bits (allowed by the format) would have been refused | The replay reader masks the link type to its lower 16 bits and accepts 1 (Ethernet) and 227 (CAN) |
| Split-value leaks | A value cut across segments leaked pieces of itself (`canary_splits`, and the "ai split" family in `canary_ai`) | Fixed in the rules engine (6 leak classes: AI value cut at a segment end, `+` phone across segments, MQTT topic VIN cut at a segment end, topic VINs with only 1 digit, AI value inside a split PUBLISH, HTML `value=`). Every class has a regression test at every cut position in `tests/test_rules.c` (`test_leak_regressions`). Trade-off: a value under an unknown key that is cut by a segment end is now masked whole (fail closed), which can over-mask a harmless value in that position |

## Not yet done

- **Public traffic data** (MQTTset, Automotive Ethernet Intrusion Dataset) and **SecretBench**: planned, not used. See [THIRD_PARTY.md](../THIRD_PARTY.md).
- **No baseline** (detect-secrets, CredSweeper) was run on the same values as the model.
- **Pi measurements** (AT-2, 5, the full AT-6 run on QNX, 8, 9, 12 on the CAN HAT): pending.
- **CAN on a real vehicle bus**: not planned for the hackathon; the bench uses invented ids and signals.
- **Fresh-eyes build and red team** (AT-10, AT-11): pending.

## Environment (all numbers above)

| Item | Value |
| --- | --- |
| CPU | 13th Gen Intel Core i7-13650HX (x86-64) |
| OS | Ubuntu 24.04.5 LTS, Linux 7.0.0-44-generic |
| Compiler | gcc 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1), `-std=gnu11 -O2` |
| Python | 3.12.3 |
| Mode | pcap replay (no root, no real-time priorities: `privgw` prints a warning and continues with normal scheduling) |
| Target hardware | Raspberry Pi 4 Model B, QNX 8.0.0 (build 2026/06/05), Cortex-A72 at 1.5 GHz, Ethernet `genet0`, 60 °C at the first run. Recorded by `sh tools/pi/pi_check.sh` in [pi_env_and_stats.txt](../results/pi/2026-12-13_first_live_run/pi_env_and_stats.txt); every Pi run since (13 and 14 Dec 2026) is under [results/pi/](../results/pi/) |

## How to reproduce

```sh
make host-test        # all Linux tests; currently fails only in host-test-e2e
make -k host-test     # keep going past a failing target
make sanitize-test    # ASan + UBSan
make tsan-test        # ThreadSanitizer
make host-test-can    # CAN only: unit + fuzz + replay + live slcan (vcan0 too, if up)
```

On the Pi: see [TEAM_TODO.md](hackathon/TEAM_TODO.md) Part 7, which gives the command, pass rule and result folder for each test.

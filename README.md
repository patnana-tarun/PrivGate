# PrivGate: real-time privacy filter for vehicle data loggers, on QNX 8.0

**Test benches record everything. PrivGate records everything except the person.**

![host-ci](../../actions/workflows/ci.yml/badge.svg)
![QNX 8.0](https://img.shields.io/badge/QNX-8.0-blue)
![Raspberry Pi](https://img.shields.io/badge/Raspberry%20Pi-4%20%2F%205-c51a4a)
![Language](https://img.shields.io/badge/language-C-555555)
![License MIT](https://img.shields.io/badge/license-MIT-green)

PrivGate sits on a vehicle test-bench network as a passive tap. It captures Ethernet frames live, masks personal data and secrets in every frame (passwords, tokens, VINs, GPS precision, driver ids, and secret-looking values found by a small on-device model), and writes only the masked frames to rolling `.pcap` files. Speeds, temperatures and fault codes stay readable, so the logs are still useful to the people who analyse them.

![Dashboard: raw traffic on the left, clean traffic on the right, masks by type, AI catches, latency, restarts](docs/images/dashboard.jpg)

*UI preview with mock data.*

> **Honest status.** All numbers below were measured on an x86 laptop in replay mode. The Raspberry Pi runs are **pending**. The QNX-only code (`capture_bpf.c`, `resmgr_qnx.c`, `supervisor.c`, `heartbeat_client.c`) has **not been compiled yet**, because the QNX SDP is not installed on the development laptop. It was written against the QNX 8.0 library reference and is first built on the Pi, see [docs/TEAM_TODO.md](docs/TEAM_TODO.md).

## Headline results

| Result | Value | Where measured |
| --- | --- | --- |
| Leaked canaries (fake secrets) in stored files, end to end, all policies | **0** of 32,993 canary checks leaked; **0** of 68 decoy checks changed (4 datasets × 3 policies) | Laptop replay, `make host-test-e2e`; Pi run pending (AT-3) |
| Stream pipeline tests | 55 / 55 pass, also clean under ThreadSanitizer and ASan/UBSan | Laptop |
| Supervisor recovery | 10x `kill -9` and 10x `kill -STOP`, every one recovered; max downtime about 200 ms with the default 200 ms backoff | Laptop (Linux build of the supervisor) |
| Replay throughput | about 150,000 frames in 0.7 s, 13 MB RSS | Laptop |
| Secret detector (on-device model) | 631 ns median per call; held-out families: recall 0.928, false-positive rate 0.061 at threshold 0.50; C and Python agree on 10,000 / 10,000 samples | Laptop |
| Pi numbers (live capture, latency under CPU load, kill test on QNX, 2-hour soak) | pending | Raspberry Pi, see [VALIDATION.md](docs/VALIDATION.md) |

## The problem

Vehicle test benches log CAN, MQTT, HTTP and UDP traffic for weeks, and the same logs travel to suppliers, cloud storage and laptops. They routinely contain driver ids, VINs, GPS positions and credentials that nobody on the receiving end needs. Cleaning the files afterwards means raw copies already exist, so the filter has to sit in the logging path, on the edge device, before anything is stored.

## Architecture

![Architecture: laptop simulator, Raspberry Pi with privgw (5 threads and priorities), privgw-sup, privgw-web and the /dev/privgw resource manager, then clean pcaps, dashboard and Wireshark](docs/images/architecture.svg)

Raw data exists only inside `privgw`: in the ring slots (zeroed after each frame is written), the bpf read buffer and the kernel. Details, fail-closed rules and design decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Where QNX is used

| QNX feature | API | File |
| --- | --- | --- |
| Live packet capture on the io-sock network stack | `open("/dev/bpf")`, `ioctl(BIOCSBLEN, BIOCSETIF, BIOCGSTATS)` | [`pkt_gateway/src/capture_bpf.c`](pkt_gateway/src/capture_bpf.c) |
| Resource manager: `/dev/privgw/{stats,recent,policy,clean}` as files | `dispatch_create`, `resmgr_attach`, `iofunc_func_init`, `dispatch_block`, `dispatch_handler`, own OCB | [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) |
| Service discovery by name | `name_attach("privgw_sup")` in the supervisor, `name_open` in the gateway | [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c), [`pkt_gateway/src/heartbeat_client.c`](pkt_gateway/src/heartbeat_client.c) |
| Heartbeat as a pulse (never blocks the gateway) | `MsgSendPulse`, `MsgReceive` / `MsgReceivePulse`, `timer_create` with `SIGEV_PULSE_INIT` | [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c), [`pkt_gateway/src/heartbeat_client.c`](pkt_gateway/src/heartbeat_client.c) |
| Stop signal for the resmgr thread | `pulse_attach`, `message_connect`, `MsgSendPulse` | [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) |
| Real-time priorities (all at most 63): capture 21, L2/L3/L4 20, resmgr 15, writer 12, supervisor 30 | `pthread_attr_setschedpolicy(SCHED_RR)`, `PTHREAD_EXPLICIT_SCHED`, `pthread_setschedparam` | [`pkt_gateway/src/gw_pipeline.c`](pkt_gateway/src/gw_pipeline.c), [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c), [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c) |
| Cycle-accurate latency timing | `ClockCycles()` scaled by `SYSPAGE_ENTRY(qtime)->cycles_per_sec` | [`common/pg_lat.c`](common/pg_lat.c) |
| Restarting the gateway with its scheduling inherited | `posix_spawnp` with `posix_spawnattr_*` | [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c) |
| Shared memory (statistics, original batch mode) | `shm_open`, `mmap` | [`common/pkt_stats.c`](common/pkt_stats.c) |
| Message passing with scatter/gather (original batch mode) | `MsgSendv`, `MsgReadv`, `MsgReplyv`, `MsgDeliverEvent` | [`pkt_server/src/server.c`](pkt_server/src/server.c), [`pkt_client/src/client.c`](pkt_client/src/client.c) |

Build a resource manager and a supervisor yourself, step by step: [docs/CODELAB.md](docs/CODELAB.md).

## Quick start

### Laptop only: replay demo (no QNX, no Pi, no root)

```sh
make host                                                              # 1. build for Linux
build/host/privgw -r tests/datasets/secrets.pcap -o /tmp/pg_out --policy strict   # 2. replay a capture through the filter
wireshark /tmp/pg_out/*.pcap                                           # 3. look at the masked result
```

Compare with the input: `wireshark tests/datasets/secrets.pcap`. Run the whole test suite with `make host-test`.

### Raspberry Pi (QNX 8.0)

Needs the QNX SDP 8.0 (free non-commercial licence), a Pi 4 or Pi 5 with the QNX Quick Start Target Image, and one Ethernet cable.

```sh
source ~/qnx800/qnxsdp-env.sh     # puts qcc (QNX SDP 8.0) on the PATH
sh tools/pi/deploy.sh             # make (qcc -Vgcc_ntoaarch64le) + copy to qnxuser@10.0.0.1:~/privgw
# on the Pi, as root (su):
sh tools/pi/pi_check.sh           # preflight: root, /dev/bpf, interface, link, disk, temperature
sh tools/pi/demo_up.sh            # bench_sink + privgw-sup -> privgw (live) + privgw-web on :8088
```

What `demo_up.sh` runs, by hand:

```sh
build/privgw-sup -- build/privgw -i cgem0 -o ./out -s 8M -k 10 --policy standard
build/privgw-web -p 8088 -b 10.0.0.1 --dev /dev/privgw --raw-url http://10.0.0.2:8090/raw
```

Interface names: Pi 5 `cgem0` (Cadence GEM driver; check with `ifconfig -l`), Pi 4 `genet0`. The scripts detect it themselves. Every step, including flashing the card, addresses and the fake fleet on the laptop: [docs/TEAM_TODO.md](docs/TEAM_TODO.md).

### QEMU

The QNX Quick Start Target Image for QEMU should allow the replay tests without hardware. **Untested**: we have not run PrivGate under QEMU.

## Validation summary

CI on every push runs `make host-test`, `make sanitize-test` (ASan and UBSan) and `make tsan-test`, plus a short libFuzzer run of the rules engine. Test coverage, measured on the laptop:

- Rules engine: 70 case tests (each under 3 policies), 1,340 split positions (a secret cut across two TCP segments at every offset), 200,000 fuzz iterations, plus one 2,000,000-iteration run under ASan.
- Stream pipeline: 55 checks; supervisor: 10x `kill -9` and 10x `kill -STOP`; dashboard server: 38 checks.
- End-to-end canary leak check: 0 of 32,993 injected fake-secret checks leaked and 0 of 68 decoy checks changed, across 4 canary datasets × 3 policies (laptop replay, `make host-test-e2e`).

The eleven acceptance tests (AT-1 to AT-11), the failures we found and how we fixed them, and the test environment: [docs/VALIDATION.md](docs/VALIDATION.md). Model details, features, training data and known errors: [docs/ML_MODEL.md](docs/ML_MODEL.md).

## Before 2 Nov 2026 vs added for the hackathon

| Existed before 2 Nov 2026 (base project, "QNX Packet Sanitizer") | Added for the hackathon |
| --- | --- |
| `pkt_server/`, `pkt_client/`, `pkt_monitor/`: batch sanitizer over QNX messages | `pkt_gateway/`: `privgw` live capture, ring, 5 threads, rolling clean pcap, resource manager |
| `common/pkt_layers.c`, `common/pkt_stats.c`: layer parsers and shared-memory statistics | `common/pg_rules*.c`, `pg_policy.c`, `pg_lat.c`: rules engine for MQTT, HTTP, JSON, split values, policies, latency |
| `demo_web/`, `demo_store/`: two demo websites | `common/pg_ml.c`, `pg_model_gen.c`, `tools/ml/`: on-device secret detector (33 features) |
| `examples/`: 10 example captures with results | `privgw_sup/`: supervisor with heartbeat pulses |
| `docs/01` to `docs/09`: batch-mode guides | `privgw_web/`: dashboard and JSON API |
| `tests/` for the batch mode | `tools/vehicle_sim.py`, `check_leaks.py`, canary datasets, AT scripts; stream, rules, fuzz, supervisor and web tests; CI |
| | `docs/ARCHITECTURE.md`, `VALIDATION.md`, `CODELAB.md`, `DEVPOST.md`, `VIDEO_SCRIPT.md`, `THIRD_PARTY.md` |

The original batch mode is unchanged and still builds with `make`. Its documentation: [docs/BATCH_MODE.md](docs/BATCH_MODE.md) (the original README), the guides [docs/01_concepts.md](docs/01_concepts.md) to [docs/09_troubleshooting.md](docs/09_troubleshooting.md), and [examples/](examples/README.md).

## Repository layout

| Folder | Contents |
| --- | --- |
| [`common/`](common/README.md) | parsers, rules engine, policies, ring helpers, model (generated C), latency |
| [`pkt_gateway/`](pkt_gateway/README.md) | `privgw`: capture backends, pipeline, rolling writer, resource manager |
| [`privgw_sup/`](privgw_sup/README.md) | supervisor |
| [`privgw_web/`](privgw_web/README.md) | dashboard server and page |
| [`tools/`](tools/README.md) | simulator, leak checker, model training, plots, AT scripts |
| [`tests/`](tests/README.md) | unit, stream, rules, fuzz, end-to-end tests; synthetic datasets |
| `results/` | model metrics and (after the Pi runs) latency, restart and soak data |
| [`docs/`](docs/README.md) | architecture, validation, codelab, interfaces, to-do list, batch-mode guides |
| `pkt_server/`, `pkt_client/`, `pkt_monitor/` | original batch mode |

## Limits and what's next

Limits of v1.0:

- Tap only: PrivGate observes a copy of the traffic and cannot send traffic. It is not an in-line device and not safety-certified.
- IPv4 only; a value cut across in-order TCP segments is followed through a 1,024-slot flow table, but there is no full reassembly (gaps and out-of-order segments reset the state); MQTT 3.1.1 only; TLS payloads cannot be read (under `strict` they are dropped).
- The model was trained on synthetic data. It misses about 7 % of secrets on held-out families at threshold 0.50 and flags about 6 % of harmless values there, see [docs/ML_MODEL.md](docs/ML_MODEL.md). Out-of-domain (CredData, source code, partial run) recall is lower.
- Fail closed at segment boundaries: under `standard` and `strict`, a value under an unknown key that is cut by a TCP segment end is masked whole, even if it would have been harmless. Free-text e-mails, VINs and phone numbers cut by a boundary can leave a harmless fragment visible in one segment; the full value never appears. MQTT 5 is wiped (decode error), not parsed.
- Pi results are pending; real-time behaviour will be reported as measured percentiles, not as a promise.
- The dashboard and policy file are for a bench network only. Run it on the bench cable, not on a shared network.
- A red-team round (48 attacks) left 10 known gaps, each written down with an example in [results/redteam.md](results/redteam.md): for example a whole object under a sensitive key, secrets in chunked bodies split across chunks, double URL encoding, and secrets written in plain sentences.
- Everything is tested with synthetic data. Treat the masking as a risk-reduction layer, not as proof that a log contains no personal data.

What's next:

| Next step | Value |
| --- | --- |
| In-line mode with two network ports | Filter on the data path, not just a tap |
| SOME/IP and DoIP decoding with schemas | Covers most in-vehicle Ethernet data |
| Full TCP reassembly, MQTT 5, IPv6 | Removes the main v1.0 limits |
| Policy files and keyed VIN pseudonyms | Configurable per project; vehicles stay linkable without exposing serials |
| QNX security policies and adaptive partitioning | Hardened, budgeted QNX service |
| Evaluation on real bench captures; a paper | Turns results into research |

The submission is tagged `v1.0-hackathon`; later work continues on a separate branch.

## Team

| Role | Member | Focus |
| --- | --- | --- |
| C | `<name>` | C core: pipeline, rules engine, model export |
| Q | `<name>` | QNX services: capture, resource manager, supervisor, Pi bring-up |
| H | `<name>` | Tools, dashboard, validation, video |

## Licence and notices

MIT, see [LICENSE](LICENSE). Third-party tools, data and licences: [THIRD_PARTY.md](THIRD_PARTY.md). All data in the repository is synthetic: invented maker codes, `example.com` addresses and made-up fleet names.

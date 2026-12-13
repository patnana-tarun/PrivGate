<img src="docs/images/logo.svg" width="72" height="72" alt="PrivGate logo: lines of text pass a yellow gate post and the personal value comes out as a black bar">

# PrivGate: real-time privacy filter for vehicle test-bench network and CAN bus logs, on QNX 8.0 and Raspberry Pi

**Test benches record everything. PrivGate records everything except the person.**

[![host-ci](https://github.com/patnana-tarun/PrivGate/actions/workflows/ci.yml/badge.svg)](https://github.com/patnana-tarun/PrivGate/actions/workflows/ci.yml)
![QNX 8.0](https://img.shields.io/badge/QNX-8.0-blue)
![Raspberry Pi](https://img.shields.io/badge/Raspberry%20Pi-4-c51a4a)
![CAN bus](https://img.shields.io/badge/CAN%20bus-ISO--TP%20%C2%B7%20UDS%20%C2%B7%20J1939-e67e22)
![Language](https://img.shields.io/badge/language-C-555555)
[![License MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

PrivGate is a passive network tap for vehicle test benches. It runs on a Raspberry Pi with QNX 8.0, captures Ethernet frames live, and masks personal data and secrets inside MQTT, HTTP and UDP/JSON payloads before anything is written to disk: passwords, tokens, e-mail addresses, phone and card numbers, driver ids, VIN serial numbers and GPS precision. A small on-device model also catches secret-looking values under keys no rule knows. Only the masked frames reach the rolling `.pcap` files, so speeds, temperatures and fault codes stay readable in Wireshark while the driver does not.

The same gateway also taps the **CAN bus** (`privgw --can`): on a Raspberry Pi 4 with a 2-channel MCP2515 CAN HAT it drives the controller itself in listen-only mode and masks VINs in OBD-II and UDS diagnostics (ISO-TP, also CAN FD and 29-bit), UDS security-access seeds and keys, J1939 vehicle position, VIN and driver id, and per-id signals such as GNSS and a driver card, in place, so the clean `.pcap` still opens in Wireshark's CAN dissectors. See [CAN bus](#can-bus-pi-4--can-hat).

![PrivGate dashboard. A dark band reads "Leak check: 0 of 836 personal values from the last 203 messages compared reached the stored copy." Below it, each message the simulator sent, with VINs, tokens and GPS digits highlighted in yellow, sits next to the copy PrivGate stored, where the same characters are black bars or zeros. Panels underneath show traffic, masks by type, model catches and latency.](docs/images/dashboard.jpg)

*The dashboard running against the real gateway (`privgw -i lo`) and the vehicle simulator on a Linux laptop. Left: what the bench sent, personal values highlighted. Right: what PrivGate stored. The band at the top checks every planted value, character by character, against the stored copy.*

> **Honest status.** The numbers in the table below were measured on an x86 laptop unless they say otherwise. Since 13 Dec 2026 all QNX code builds with `qcc` from QNX SDP 8.0 without warnings, and the Ethernet gateway has run live on a **Raspberry Pi 4** (QNX 8.0.0, `genet0`): 4,731 frames, 0 drops, 0 of 6,319 canaries leaked, 0 of 94 decoys changed ([results/pi/2026-12-13_first_live_run](results/pi/2026-12-13_first_live_run/leak_check.txt)). That first run found two capture bugs that no laptop test could reach (io-sock delivers nothing to a `/dev/bpf` reader without a filter; the record header is 26 bytes, not `sizeof(struct bpf_hdr)`); both are fixed in `capture_bpf.c`. Still **pending** on the Pi: latency under CPU load, the kill test on QNX, the 2-hour soak, and the CAN tap. See [docs/hackathon/TEAM_TODO.md](docs/hackathon/TEAM_TODO.md).

## QNX Global Hackathon submission at a glance

| | |
| --- | --- |
| Category | **Automotive & Mobility** |
| Runs on | **QNX 8.0** (QNX SDP 8.0, QNX Everywhere non-commercial licence) |
| Target | **Raspberry Pi 4** (Ethernet tap, and CAN tap with a 2-CH MCP2515 CAN HAT), QNX 8.0 Quick Start Target Image, `aarch64le`. QEMU x86_64: possible build variant, not tested |
| Toolchain | `qcc -Vgcc_ntoaarch64le` from QNX SDP 8.0, GNU make (`make` in the repo root); host tests: gcc / clang on Linux |
| QNX-specific code | [Where QNX is used](#where-qnx-is-used): `/dev/bpf` capture, resource manager, `name_attach` + pulses, `SCHED_RR` priorities, `mmap_device_memory`, `ClockCycles`, `MsgSendv` |
| Tutorial | [docs/CODELAB.md](docs/CODELAB.md): build a QNX 8.0 resource manager and a pulse-based supervisor |
| New since 2 Nov 2026 | See [Before 2 Nov 2026 vs added for the hackathon](#before-2-nov-2026-vs-added-for-the-hackathon) |

**Contents:** [For judges](#for-judges-where-to-look) · [Results](#headline-results) · [Architecture](#architecture) · [Where QNX is used](#where-qnx-is-used) · [Quick start](#quick-start) · [CAN bus](#can-bus-pi-4--can-hat) · [Validation](#validation-summary) · [Repository layout](#repository-layout) · [Limits](#limits-and-whats-next) · [Contributing](#contributing-security-and-citation)

## For judges: where to look

| If you have | Look at |
| --- | --- |
| 1 minute | The screenshot above and the [architecture diagram](#architecture) |
| 5 minutes | [Where QNX is used](#where-qnx-is-used), then [docs/VALIDATION.md](docs/VALIDATION.md) for the acceptance tests and the bugs they found |
| 15 minutes | Run the [laptop live demo](#laptop-live-demo-with-the-dashboard-linux-root) and change the policy from the dashboard |
| Code | [`pkt_gateway/src/gw_pipeline.c`](pkt_gateway/src/gw_pipeline.c) (threads and ring), [`common/pg_rules.c`](common/pg_rules.c) (masking), [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) (resource manager) |

## Headline results

| Result | Value | Where measured |
| --- | --- | --- |
| Leaked canaries (fake secrets) in stored files, end to end, all policies | **0** of 32,993 canary checks leaked; **0** of 68 decoy checks changed (4 datasets × 3 policies) | Laptop replay, `make host-test-e2e`; Pi run pending (AT-3) |
| Stream pipeline tests | 63 / 63 pass, also clean under ThreadSanitizer and ASan/UBSan | Laptop |
| CAN bus: leaked canaries in stored files, all policies | **0** of 732 canary checks leaked (VIN, GPS, driver id, seed/key in decoded CAN, ISO-TP and J1939 views); **0** of 25 decoy checks changed (2 datasets × 3 policies, plus a live slcan run) | Laptop, `make host-test-can`; Pi 4 + CAN HAT pending (AT-12) |
| Supervisor recovery | 10x `kill -9` and 10x `kill -STOP`, every one recovered; max downtime 202 ms with the default 200 ms backoff | Laptop (Linux build of the supervisor) |
| Replay throughput | about 150,000 frames in 0.7 s, 13 MB RSS | Laptop |
| Secret detector (on-device model) | 631 ns median per call; held-out families: recall 0.928, false-positive rate 0.061 at threshold 0.50; C and Python agree on 10,000 / 10,000 samples | Laptop |
| Pi numbers (live capture, latency under CPU load, kill test on QNX, 2-hour soak) | pending | Raspberry Pi, see [VALIDATION.md](docs/VALIDATION.md) |

## The problem

Vehicle test benches log CAN, MQTT, HTTP and UDP traffic for weeks, and the same logs travel to suppliers, cloud storage and laptops. They routinely contain driver ids, VINs, GPS positions and credentials that nobody on the receiving end needs. Cleaning the files afterwards means raw copies already exist, so the filter has to sit in the logging path, on the edge device, before anything is stored.

## Architecture

![PrivGate architecture: raw Ethernet and CAN traffic from a vehicle test bench enters a Raspberry Pi running QNX 8.0. Inside the Privacy Gateway, the only place raw data exists, frames are captured, decoded, masked by privacy rules and an on-device AI model, and written as clean logs. A watchdog supervisor restarts the gateway on a crash or hang; a QNX resource manager exposes policy, stats and the clean feed to the dashboard. Only clean logs and the dashboard leave the device](docs/images/architecture.svg)

In the code: Privacy Gateway = `privgw`, Watchdog supervisor = `privgw-sup`, Control & stats files = `/dev/privgw` (resource manager inside `privgw`), Dashboard server = `privgw-web`. Raw data exists only inside `privgw`: in the ring slots (zeroed after each frame is written), the bpf read buffer and the kernel. Details, fail-closed rules and design decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Where QNX is used

| QNX feature | API | File |
| --- | --- | --- |
| Live packet capture on the io-sock network stack | `open("/dev/bpf")`, `ioctl(BIOCSBLEN, BIOCSETIF, BIOCGSTATS)` | [`pkt_gateway/src/capture_bpf.c`](pkt_gateway/src/capture_bpf.c) |
| Resource manager: `/dev/privgw/{stats,recent,policy,clean}` as files | `dispatch_create`, `resmgr_attach`, `iofunc_func_init`, `dispatch_block`, `dispatch_handler`, own OCB | [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) |
| Service discovery by name | `name_attach("privgw_sup")` in the supervisor, `name_open` in the gateway | [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c), [`pkt_gateway/src/heartbeat_client.c`](pkt_gateway/src/heartbeat_client.c) |
| Heartbeat as a pulse (never blocks the gateway) | `MsgSendPulse`, `MsgReceive` / `MsgReceivePulse`, `timer_create` with `SIGEV_PULSE_INIT` | [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c), [`pkt_gateway/src/heartbeat_client.c`](pkt_gateway/src/heartbeat_client.c) |
| Stop signal for the resmgr thread | `pulse_attach`, `message_connect`, `MsgSendPulse` | [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) |
| Real-time priorities (all at most 63): capture 21, L2/L3/L4 20, resmgr 15, writer 12, supervisor 30 | `pthread_attr_setschedpolicy(SCHED_RR)`, `PTHREAD_EXPLICIT_SCHED`, `pthread_setschedparam` | [`pkt_gateway/src/gw_pipeline.c`](pkt_gateway/src/gw_pipeline.c), [`pkt_gateway/src/resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c), [`privgw_sup/src/supervisor.c`](privgw_sup/src/supervisor.c) |
| CAN capture without a driver: MCP2515 on the Pi 4's SPI0, registers mapped by the gateway | `mmap_device_memory` (BCM2711 SPI0 / GPIO), `ThreadCtl(_NTO_TCTL_IO)` | [`pkt_gateway/src/capture_mcp2515.c`](pkt_gateway/src/capture_mcp2515.c) |
| CAN through the QNX CAN driver (alternative) | `devctl(CAN_DEVCTL_RX_FRAME_RAW_NOBLOCK / READ_CANMSG_EXT / SET_MFILTER)` on `/dev/canN/rx0` | [`pkt_gateway/src/capture_qnxcan.c`](pkt_gateway/src/capture_qnxcan.c) |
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

### Laptop live demo with the dashboard (Linux, root)

The same chain as on the bench, on the loopback interface. Live capture and the real-time priorities need root, so run the block in a root shell (`sudo -s`).

```sh
make host
build/host/bench_sink &                                                # accepts the simulator's TCP/UDP
build/host/privgw -i lo -o /tmp/pg_live --state-dir /tmp/privgw --policy standard &
build/host/privgw-web -p 8088 --dev /tmp/privgw --raw-url http://localhost:8090/raw &
sleep 1
python3 tools/vehicle_sim.py --target 127.0.0.1 --rate 20 --duration 600 &
```

Open http://localhost:8088. On loopback the gateway also sees the dashboard's own requests; the page hides them unless you tick "Show all stored frames". For the page without any gateway, see [privgw_web/README.md](privgw_web/README.md#run-it-on-linux-without-the-gateway-ui-mock).

### Raspberry Pi (QNX 8.0)

Needs the QNX SDP 8.0 (free non-commercial licence), a Raspberry Pi 4 with the QNX Quick Start Target Image, and one Ethernet cable.

```sh
source ~/qnx800/qnxsdp-env.sh     # puts qcc (QNX SDP 8.0) on the PATH
sh tools/pi/deploy.sh             # make (qcc -Vgcc_ntoaarch64le) + copy to qnxuser@10.0.0.1:~/privgw
# on the Pi, as root (su):
sh tools/pi/pi_check.sh           # preflight: root, /dev/bpf, interface, link, disk, temperature
sh tools/pi/demo_up.sh            # bench_sink + privgw-sup -> privgw (live) + privgw-web on :8088
```

What `demo_up.sh` runs, by hand:

```sh
build/privgw-sup -- build/privgw -i genet0 -o ./out -s 8M -k 10 --policy standard
build/privgw-web -p 8088 -b 10.0.0.1 --dev /dev/privgw --raw-url http://10.0.0.2:8090/raw
```

Interface name on the Pi 4: `genet0` (check with `ifconfig -l`). The scripts detect it themselves. Every step, including flashing the card, addresses and the fake fleet on the laptop: [docs/hackathon/TEAM_TODO.md](docs/hackathon/TEAM_TODO.md). Day-to-day start, data access, stop and troubleshooting: [docs/RUNBOOK.md](docs/RUNBOOK.md).

### CAN bus (Pi 4 + CAN HAT)

On the laptop, no hardware: replay the CAN bench capture, or run a live virtual bus.

```sh
build/host/privgw -r tests/datasets/can_bench.pcap -o /tmp/pg_can --policy standard
python3 tools/check_leaks.py --manifest tests/datasets/can_bench.jsonl /tmp/pg_can   # 0 leaked
sudo sh tools/can_linux_up.sh vcan                                     # virtual bus vcan0
build/host/privgw --can vcan0 -o /tmp/pg_can_live &
python3 tools/can_sim.py --iface vcan0 --cycles 100 --manifest run.jsonl
```

On the Pi 4 (QNX 8.0) with a Waveshare 2-CH CAN HAT (two MCP2515, 16 MHz). privgw maps SPI0 itself, so no CAN driver runs; CAN0 stays **listen-only** and never transmits or ACKs. This backend is for the Pi 4 only (BCM2711 register addresses) and refuses to start on any other board.

```sh
MODE=check    sh tools/pi/can_up.sh   # both MCP2515 answer on SPI0?
MODE=selftest sh tools/pi/can_up.sh   # Pi only: CAN1 plays the bench bus into CAN0 (wire H-H, L-L)
MODE=desk     sh tools/pi/can_up.sh   # laptop USB-CAN adapter sends tools/can_sim.py; CAN1 only ACKs
sh tools/pi/can_down.sh
```

Dashboard on port 8089 (a CAN card replaces the model card). Wiring, termination and the step-by-step bring-up: [docs/hackathon/TEAM_TODO.md, Part 7b](docs/hackathon/TEAM_TODO.md#part-7b-can-bus-on-the-pi-4-optional-half-a-day).

### QEMU

The QNX Quick Start Target Image for QEMU should allow the replay tests without hardware. **Untested**: we have not run PrivGate under QEMU.

## Validation summary

CI on every push runs `make host-test`, `make sanitize-test` (ASan and UBSan) and `make tsan-test`, plus a short libFuzzer run of the rules engine. Test coverage, measured on the laptop:

- Rules engine: 70 case tests (each under 3 policies), 1,340 split positions (a secret cut across two TCP segments at every offset), 200,000 fuzz iterations, plus one 2,000,000-iteration run under ASan.
- Stream pipeline: 63 checks; supervisor: 10x `kill -9` and 10x `kill -STOP`; dashboard server: 38 checks.
- End-to-end canary leak check: 0 of 32,993 injected fake-secret checks leaked and 0 of 68 decoy checks changed, across 4 canary datasets × 3 policies (laptop replay, `make host-test-e2e`).
- CAN (`make host-test-can`): unit tests of the CAN sanitizer, MCP2515 bit timing and slcan parsing, 200,000 random records (header and length never change), replay of 2 CAN datasets × 3 policies with 0 of 732 canary checks leaked, and a live capture through a simulated USB-CAN adapter on a pseudo-terminal.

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
| | `common/pg_can.c`, `capture_mcp2515.c` / `capture_socketcan.c` / `capture_qnxcan.c` / `capture_can.c`, `tools/can_sim.py`, `tools/canlib.py`: CAN bus capture and masking (ISO-TP, UDS, OBD-II, J1939) |
| | `docs/ARCHITECTURE.md`, `VALIDATION.md`, `CODELAB.md`, `DEVPOST.md`, `VIDEO_SCRIPT.md`, `THIRD_PARTY.md` |

The original batch mode is unchanged and still builds with `make`. Its documentation: [docs/batch/BATCH_MODE.md](docs/batch/BATCH_MODE.md) (the original README), the guides [docs/batch/01_concepts.md](docs/batch/01_concepts.md) to [docs/batch/09_troubleshooting.md](docs/batch/09_troubleshooting.md), and [examples/](examples/README.md).

## Repository layout

```text
PrivGate/
├── pkt_gateway/     privgw: capture (bpf, AF_PACKET, MCP2515, SocketCAN, slcan, QNX CAN), pipeline, writer, resmgr
├── common/          rules engine, CAN sanitizer (pg_can.c), policies, model, latency, parsers
├── privgw_sup/      supervisor (heartbeat pulses, restart)
├── privgw_web/      dashboard server and page
├── tools/           simulators (Ethernet, CAN), leak checker, Pi scripts (tools/pi/), AT scripts, model training
├── tests/           unit, stream, CAN, fuzz, end-to-end tests; synthetic datasets
├── docs/            architecture, interfaces, validation, codelab; hackathon/ and batch/ guides; images/
├── results/         model metrics, red-team report; Pi measurements after the runs
├── examples/        10 example captures with results (batch mode)
├── mk/              make fragments, one per work package (included by the Makefile)
├── pkt_server/ pkt_client/ pkt_monitor/ demo_web/ demo_store/   original batch mode
└── .github/         CI (tests, sanitizers, fuzzing), issue and pull-request templates
```

| Folder | Contents |
| --- | --- |
| [`pkt_gateway/`](pkt_gateway/README.md) | `privgw`: capture backends, pipeline, rolling writer, resource manager |
| [`common/`](common/README.md) | parsers, rules engine, CAN sanitizer, policies, model (generated C), latency |
| [`privgw_sup/`](privgw_sup/README.md) | supervisor |
| [`privgw_web/`](privgw_web/README.md) | dashboard server and page |
| [`tools/`](tools/README.md) | simulators, leak checker, Pi and CAN scripts, model training, plots, AT scripts |
| [`tests/`](tests/README.md) | unit, stream, rules, CAN, fuzz, end-to-end tests; synthetic datasets |
| `results/` | model metrics, red-team report, and (after the Pi runs) latency, restart and soak data |
| [`docs/`](docs/README.md) | architecture, validation, codelab, interfaces; [`docs/hackathon/`](docs/hackathon/TEAM_TODO.md) to-do list, video, Devpost; [`docs/batch/`](docs/batch/BATCH_MODE.md) batch-mode guides |
| [`examples/`](examples/README.md) | example captures with their sanitized results |
| `pkt_server/`, `pkt_client/`, `pkt_monitor/`, `demo_web/`, `demo_store/` | original batch mode |

## Limits and what's next

Limits of v1.0:

- Tap only: PrivGate observes a copy of the traffic and cannot send traffic. It is not an in-line device and not safety-certified.
- IPv4 only; a value cut across in-order TCP segments is followed through a 1,024-slot flow table, but there is no full reassembly (gaps and out-of-order segments reset the state); MQTT 3.1.1 only; TLS payloads cannot be read (under `strict` they are dropped).
- The model was trained on synthetic data. It misses about 7 % of secrets on held-out families at threshold 0.50 and flags about 6 % of harmless values there, see [docs/ML_MODEL.md](docs/ML_MODEL.md). Out-of-domain (CredData, source code, partial run) recall is lower.
- Fail closed at segment boundaries: under `standard` and `strict`, a value under an unknown key that is cut by a TCP segment end is masked whole, even if it would have been harmless. Free-text e-mails, VINs and phone numbers cut by a boundary can leave a harmless fragment visible in one segment; the full value never appears. MQTT 5 is wiped (decode error), not parsed.
- Pi results are pending; real-time behaviour will be reported as measured percentiles, not as a promise.
- CAN: masking knows the diagnostic protocols (ISO-TP, OBD-II, UDS, J1939) and the bench ids; proprietary signals need a rule per id (`--can-rules`, see [`tools/can_rules.example`](tools/can_rules.example)), or `strict`, which wipes every id it does not know. Unmasked signals such as speed traces can still re-identify a driver. The MCP2515 is classic CAN only (no CAN FD on the bus; CAN FD works over SocketCAN and in replays). The QNX `can-mcp2515` driver path (`/dev/canN/rx0`) is not passive: that driver ACKs, so the passive tap is privgw's own `mcp2515:N` backend. The MCP2515 code is untested on hardware until the Pi run.
- The dashboard and policy file are for a bench network only. Run it on the bench cable, not on a shared network.
- A red-team round (48 attacks) left 10 known gaps, each written down with an example in [results/redteam.md](results/redteam.md): for example a whole object under a sensitive key, secrets in chunked bodies split across chunks, double URL encoding, and secrets written in plain sentences.
- Everything is tested with synthetic data. Treat the masking as a risk-reduction layer, not as proof that a log contains no personal data.

What's next:

| Next step | Value |
| --- | --- |
| In-line mode with two network ports | Filter on the data path, not just a tap |
| SOME/IP and DoIP decoding with schemas | Covers most in-vehicle Ethernet data |
| CAN rules from a DBC file; MCP2518FD (CAN FD) HAT; interrupt-driven SPI through `io-spi` | Real vehicle signals without hand-written rules; CAN FD on the Pi |
| Full TCP reassembly, MQTT 5, IPv6 | Removes the main v1.0 limits |
| Policy files and keyed VIN pseudonyms | Configurable per project; vehicles stay linkable without exposing serials |
| QNX security policies and adaptive partitioning | Hardened, budgeted QNX service |
| Evaluation on real bench captures; a paper | Turns results into research |

The submitted state will be tagged `v1.0-hackathon`; later work continues on a separate branch.

## Team

| Role | Member | Focus |
| --- | --- | --- |
| C | `<name>` | C core: pipeline, rules engine, model export |
| Q | `<name>` | QNX services: capture, resource manager, supervisor, Pi bring-up |
| H | `<name>` | Tools, dashboard, validation, video |

## Keywords

QNX 8.0, QNX Neutrino RTOS, Raspberry Pi 4, CAN bus, CAN FD, ISO-TP, UDS, OBD-II, J1939, MCP2515, SocketCAN, slcan, automotive data privacy, connected vehicle telemetry, GDPR, vehicle test bench, network tap, packet capture, pcap anonymisation, PII redaction, secret detection, MQTT, HTTP, VIN masking, GPS coarsening, resource manager, real-time, edge computing.

Suggested GitHub topics (at most 20): `qnx`, `qnx-neutrino`, `raspberry-pi`, `automotive`, `privacy`, `pii-redaction`, `data-anonymization`, `gdpr`, `can-bus`, `socketcan`, `j1939`, `obd2`, `uds`, `mcp2515`, `pcap`, `packet-capture`, `mqtt`, `wireshark`, `real-time`, `embedded-c`.

Repository description (the "About" box, about 150 characters): *Real-time privacy filter for vehicle test benches: masks VINs, GPS, driver ids and secrets in Ethernet and CAN bus logs on QNX 8.0 / Raspberry Pi.*

## Contributing, security and citation

Contributions are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) (build, tests, rules for masking changes) and the [code of conduct](CODE_OF_CONDUCT.md). Found a way to get a personal value past PrivGate? Report it privately, see [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md). To cite PrivGate, use [CITATION.cff](CITATION.cff) (GitHub's "Cite this repository" button).

## Licence and notices

MIT, see [LICENSE](LICENSE). Third-party tools, data and licences: [THIRD_PARTY.md](THIRD_PARTY.md). All data in the repository is synthetic: invented maker codes, `example.com` addresses and made-up fleet names.

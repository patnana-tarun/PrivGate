<img src="docs/images/logo.svg" width="72" height="72" alt="PrivGate logo: lines of text pass a yellow gate post and the personal value comes out as a solid bar">

# PrivGate: real-time privacy filter for vehicle network and CAN bus logs on QNX 8.0

**Test benches record everything. PrivGate records everything except the person.**

[![host-ci](https://github.com/patnana-tarun/PrivGate/actions/workflows/ci.yml/badge.svg)](https://github.com/patnana-tarun/PrivGate/actions/workflows/ci.yml)
![QNX 8.0](https://img.shields.io/badge/QNX-8.0-blue)
![Raspberry Pi 4](https://img.shields.io/badge/Raspberry%20Pi-4-c51a4a)
![Language: C](https://img.shields.io/badge/language-C-555555)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

PrivGate is a passive network tap for vehicle test benches, built for the **QNX Global Hackathon** (Automotive & Mobility). It runs on a Raspberry Pi 4 with **QNX 8.0**, captures Ethernet traffic live, and masks personal data and secrets in MQTT, HTTP and UDP/JSON payloads **before anything is written to disk**: passwords, tokens, e-mail addresses, phone and card numbers, driver IDs, VIN serial numbers and GPS precision. The stored `.pcap` files still open in Wireshark, so speeds, temperatures and fault codes stay readable while the driver does not. The same gateway can also tap the **CAN bus** (ISO-TP, UDS, OBD-II, J1939); that path is verified on the laptop and is not yet run on the Pi.

## Demo video

[![PrivGate demo video (2:55): title card with the project name, description and team](docs/images/video-thumbnail.jpg)](docs/hackathon/video/PrivGate_demo.mp4)

**[Watch the demo (2:55, MP4)](docs/hackathon/video/PrivGate_demo.mp4)** · [captions (SRT)](docs/hackathon/video/PrivGate_demo.srt) · [script and fact sheet](docs/hackathon/VIDEO_SCRIPT.md). It was recorded live from the Raspberry Pi 4 on 14 Dec 2026. Every number in the video has a caption saying whether it was measured on the Pi or on a laptop, and all data shown is synthetic.

## The problem

Vehicle test benches log CAN, MQTT, HTTP and UDP traffic for weeks, and those logs travel to suppliers, cloud storage and laptops. They routinely contain driver IDs, VINs, GPS positions and credentials that nobody on the receiving end needs. Cleaning the files afterwards still leaves raw copies behind, so the filter has to sit **in the logging path, on the edge device**, before anything is stored.

## The solution

PrivGate sits on the bench cable as a listen-only tap and is the only place where raw data exists. Each frame is captured, decoded, masked by protocol-aware rules and a small on-device model, then written to a rolling clean `.pcap`. A QNX watchdog restarts the gateway after a crash or hang, and a QNX resource manager exposes the policy, live statistics and the clean feed as files under `/dev/privgw`.

![PrivGate dashboard: on the left, each message the simulator sent with VINs, tokens and GPS digits highlighted; on the right, the copy PrivGate stored with the same characters masked. A band at the top reports 0 of 836 personal values reached the stored copy.](docs/images/dashboard.jpg)

## Key features

- **Masking before storage:** raw frames live only in ring slots that are zeroed after each write. Same-length masking keeps every packet decodable in Wireshark.
- **Protocol-aware rules** for MQTT 3.1.1, HTTP (forms, JSON, headers, cookies), UDP/JSON and DNS, including values split across TCP segments.
- **On-device secret detector:** a 33-feature logistic-regression model, compiled to C, catches secret-looking values under keys no rule knows. It reports the key and score, never the value.
- **Three policies** (`lenient`, `standard`, `strict`), switched live with `echo strict > /dev/privgw/policy`; `strict` fails closed and wipes anything it cannot read.
- **Self-healing:** a supervisor watches heartbeat pulses and restarts the gateway after `kill -9` or a hang.
- **Live dashboard** that compares what was sent with what was stored, character by character.
- **CAN bus tap** (`privgw --can`): masks VINs in OBD-II/UDS diagnostics, UDS seeds and keys, and J1939 position, VIN and driver ID. Backends: a listen-only MCP2515 driver for the Pi 4, SocketCAN, slcan and the QNX CAN driver.

## Architecture

![PrivGate architecture: raw Ethernet and CAN traffic from a vehicle test bench enters a Raspberry Pi running QNX 8.0. Inside the Privacy Gateway, the only place raw data exists, frames are captured, decoded, masked by privacy rules and an on-device AI model, and written as clean logs. A watchdog supervisor restarts the gateway on a crash or hang; a QNX resource manager exposes policy, stats and the clean feed to the dashboard. Only clean logs and the dashboard leave the device.](docs/images/architecture.svg)

| Process | Role |
| --- | --- |
| `privgw` | The gateway: capture → L2/L3/L4 decode → mask → rolling clean pcap writer, five real-time threads around a ring buffer; also serves `/dev/privgw/{policy,stats,recent,clean}` |
| `privgw-sup` | Watchdog: receives heartbeat pulses and respawns `privgw` on a crash or hang |
| `privgw-web` | Dashboard and JSON API; reads only clean data |

Details, fail-closed rules and design decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Flags, files and JSON formats: [docs/INTERFACES.md](docs/INTERFACES.md).

### Where QNX is used

| QNX feature | API | File |
| --- | --- | --- |
| Live capture on io-sock | `/dev/bpf`, `BIOCSETIF`, `BIOCGSTATS` | [`capture_bpf.c`](pkt_gateway/src/capture_bpf.c) |
| Resource manager `/dev/privgw/*` | `resmgr_attach`, `iofunc_*`, `dispatch_*` | [`resmgr_qnx.c`](pkt_gateway/src/resmgr_qnx.c) |
| Heartbeat and service discovery | `name_attach` / `name_open`, `MsgSendPulse`, `timer_create` with pulses | [`supervisor.c`](privgw_sup/src/supervisor.c), [`heartbeat_client.c`](pkt_gateway/src/heartbeat_client.c) |
| Real-time priorities | `SCHED_RR`: capture 21, decode 20, resmgr 15, writer 12, supervisor 30 | [`gw_pipeline.c`](pkt_gateway/src/gw_pipeline.c) |
| Restarting the gateway | `posix_spawnp` with `posix_spawnattr_*` | [`supervisor.c`](privgw_sup/src/supervisor.c) |
| Cycle-accurate latency | `ClockCycles()`, `SYSPAGE_ENTRY(qtime)` | [`pg_lat.c`](common/pg_lat.c) |
| CAN without a driver (Pi 4) | `mmap_device_memory` on BCM2711 SPI0, `ThreadCtl(_NTO_TCTL_IO)` | [`capture_mcp2515.c`](pkt_gateway/src/capture_mcp2515.c) |

Tutorial: build a QNX 8.0 resource manager and a pulse-based supervisor yourself in [docs/CODELAB.md](docs/CODELAB.md).

## Results

Every number below names where it was measured. Full acceptance tests (AT-1 to AT-12), including what is still pending: [docs/VALIDATION.md](docs/VALIDATION.md).

| Result | Value | Measured on | Evidence |
| --- | --- | --- | --- |
| Live capture, standard policy | 4,731 frames, 0 drops; **0 of 6,319** canaries leaked, 0 of 94 decoys changed | Pi 4, QNX 8.0 (13 Dec 2026) | [first live run](results/pi/2026-12-13_first_live_run/leak_check.txt) |
| Strict policy after our own attacks | Attacks found 5 leaks, all fixed; then **0 of 16,318** canaries stored, 0 of 95 decoys changed | Pi 4, QNX 8.0 (14 Dec 2026) | [strict edge cases](results/pi/2026-12-14_strict_edge_cases/NOTES.md) |
| Recovery after `kill -9` / a hang | 5 of 5 and 5 of 5 recovered: 371–592 ms / 417–422 ms | Pi 4, QNX 8.0 (14 Dec 2026) | [video takes](results/pi/2026-12-14_video_takes/NOTES.md) |
| End-to-end leak check, 4 datasets × 3 policies | **0 of 32,993** canary checks leaked, 0 of 68 decoy checks changed | Laptop replay | `make host-test-e2e` |
| CAN bus, 2 datasets × 3 policies | **0 of 732** canary checks leaked, 0 of 25 decoy checks changed | Laptop | `make host-test-can` |
| Secret detector, held-out secret types | Recall 0.928, false-positive rate 0.061 at threshold 0.50; C and Python agree on 10,000 / 10,000 | Laptop | [docs/ML_MODEL.md](docs/ML_MODEL.md) |

### Before and after in Wireshark

The same packet as captured on the bench cable (left) and as stored by PrivGate on the Pi (right). The masked values keep their length, so Wireshark still decodes every field. MAC addresses are blurred in these screenshots.

![Wireshark, HTTP login POST: the raw capture shows email lena.lindqvist11@example.com and a password; the stored copy shows the email local part and the password as asterisks of the same length.](docs/images/wireshark/login_before_after.png)

![Wireshark, UDP/JSON telemetry: the raw capture shows the full VIN, 6-decimal GPS and a driver ID; the stored copy keeps the VIN maker code NWF, GPS to two decimals and masks the driver ID, while speed, battery temperatures and fault code P0420 are unchanged.](docs/images/wireshark/telemetry_before_after.png)

## Technology stack

| Area | Used |
| --- | --- |
| Target | QNX 8.0 (QNX SDP 8.0, non-commercial licence), Raspberry Pi 4, `aarch64le` |
| Gateway, supervisor, dashboard server | C (gnu11), POSIX threads, QNX resource manager and pulses; `qcc` for QNX, gcc/clang for Linux |
| Dashboard | Plain HTML, CSS and JavaScript (no framework), served by `privgw-web` |
| Tools and tests | Python 3 (standard library): vehicle and CAN simulators, leak checker, dataset generators |
| Model training (offline) | Python, scikit-learn, NumPy; exported to C as [`common/pg_model_gen.c`](common/pg_model_gen.c) |
| Quality | GitHub Actions: unit, stream and end-to-end tests, ASan/UBSan, ThreadSanitizer, libFuzzer |
| Analysis | Wireshark / tcpdump on the stored `.pcap` files |

## Getting started

### Requirements

- **Laptop demo and tests:** Linux (or WSL2 on Windows) with `gcc`, `make` and `python3`. Nothing else: the tests use only the Python standard library.
- **On the Pi:** QNX SDP 8.0 (free non-commercial licence), a Raspberry Pi 4 with the QNX 8.0 Quick Start Target Image, and one Ethernet cable.

### 1. Build and test on Linux

```sh
git clone https://github.com/patnana-tarun/PrivGate.git
cd PrivGate
make host          # builds privgw, privgw-sup, privgw-web and tools into build/host/
make host-test     # all unit, stream, CAN, end-to-end, supervisor and web tests
```

### 2. Replay demo (no QNX, no Pi, no root)

```sh
build/host/privgw -r tests/datasets/secrets.pcap -o /tmp/pg_out --policy strict
wireshark tests/datasets/secrets.pcap /tmp/pg_out/*.pcap     # compare input and masked output
```

### 3. Live demo with the dashboard (Linux, root)

Live capture and real-time priorities need root, so run this in a root shell (`sudo -s`):

```sh
build/host/bench_sink &
build/host/privgw -i lo -o /tmp/pg_live --state-dir /tmp/privgw --policy standard &
build/host/privgw-web -p 8088 --dev /tmp/privgw --raw-url http://localhost:8090/raw &
sleep 1
python3 tools/vehicle_sim.py --target 127.0.0.1 --rate 20 --duration 600 &
```

Open <http://localhost:8088>.

### 4. On the Raspberry Pi 4 (QNX 8.0)

```sh
source ~/qnx800/qnxsdp-env.sh     # puts qcc on the PATH
sh tools/pi/deploy.sh             # cross-compiles and copies to qnxuser@10.0.0.1:~/privgw
# on the Pi, as root:
sh tools/pi/pi_check.sh           # preflight: /dev/bpf, interface, link, disk
sh tools/pi/demo_up.sh            # supervisor + gateway (live on genet0) + dashboard on :8088
```

Start to finish, including flashing the card, addresses, the leak check and troubleshooting: [docs/RUNBOOK.md](docs/RUNBOOK.md). CAN bus on the laptop (`vcan0`) and on the Pi 4 with a 2-CH MCP2515 CAN HAT: [tools/README.md](tools/README.md) and [Part 7b of the team guide](docs/hackathon/TEAM_TODO.md#part-7b-can-bus-on-the-pi-4-optional-half-a-day).

## Repository layout

| Folder | Contents |
| --- | --- |
| [`pkt_gateway/`](pkt_gateway/README.md) | `privgw`: capture backends (bpf, AF_PACKET, MCP2515, SocketCAN, slcan, QNX CAN), pipeline, rolling writer, resource manager |
| [`common/`](common/README.md) | Rules engine, CAN sanitizer, policies, model (generated C), latency, packet parsers |
| [`privgw_sup/`](privgw_sup/README.md) | Watchdog supervisor |
| [`privgw_web/`](privgw_web/README.md) | Dashboard server and page |
| [`tools/`](tools/README.md) | Simulators, leak checker, Pi and CAN scripts, model training, acceptance-test scripts |
| [`tests/`](tests/README.md) | Unit, stream, rules, CAN, fuzz and end-to-end tests; synthetic datasets |
| [`docs/`](docs/README.md) | Architecture, interfaces, validation, runbook, codelab; [hackathon](docs/hackathon/) and [batch-mode](docs/batch/BATCH_MODE.md) guides |
| `results/` | Pi measurements, model metrics, red-team report |
| [`examples/`](examples/README.md) | Example captures with sanitized results (batch mode) |
| `pkt_server/`, `pkt_client/`, `pkt_monitor/`, `demo_web/`, `demo_store/` | Original batch sanitizer (before the hackathon) |

### Built during the hackathon

PrivGate grew out of a team member's earlier batch sanitizer, "QNX Packet Sanitizer" (QNX message passing; the `pkt_*` folders, `demo_*` sites, `examples/` and `docs/batch/`, all from before 2 Nov 2026). Everything else was added for the hackathon: the live gateway, rules engine, on-device model, supervisor, resource manager, dashboard, CAN capture and masking, simulators, leak checker, tests and CI. The original batch mode still builds unchanged with `make`.

## Limitations

- A tap only: PrivGate observes a copy of the traffic and never transmits. It is not an in-line filter and not safety-certified.
- IPv4 and MQTT 3.1.1 only; no full TCP reassembly; TLS payloads cannot be read (under `strict` they are dropped).
- The model was trained on synthetic data and misses about 7 % of secrets on held-out types.
- A red-team round left 10 documented gaps, each with an example: [results/redteam.md](results/redteam.md).
- Still pending on the Pi: latency under CPU load, the full 10 + 10 fault test, the 2-hour soak, and the CAN HAT run. See [docs/VALIDATION.md](docs/VALIDATION.md).
- Everything is tested with synthetic data. Treat PrivGate as a risk-reduction layer, not as proof that a log holds no personal data.

## Team

| Member | Role |
| --- | --- |
| **L K M Prem Chand Korukonda** | C core: pipeline, rules engine, model export |
| **Tarun Patnana** | QNX services: capture, resource manager, supervisor, Pi bring-up |
| **Lalitha Saranya Pathi** | Tools, dashboard, validation, video |

## Acknowledgements

- Built with the **QNX Software Development Platform 8.0** under the QNX non-commercial licence, for the QNX Global Hackathon.
- Dashboard typefaces **Archivo** and **Fragment Mono** (SIL Open Font License 1.1).
- Demo voice-over generated with **Kokoro-82M** (Apache-2.0), an open-weight text-to-speech model, run locally.
- The full list of third-party tools, data and licences is in [THIRD_PARTY.md](THIRD_PARTY.md).

## Contributing, security and licence

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). If you find a way to get a personal value past PrivGate, please report it privately as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md); to cite the project, use [CITATION.cff](CITATION.cff).

Released under the [MIT License](LICENSE). All data in this repository is synthetic: invented VIN maker codes, `example.com` addresses and made-up fleet names. The one real capture, in [`examples/01_real_capture_dns/`](examples/01_real_capture_dns/README.md), holds only DNS look-ups and connection set-ups.

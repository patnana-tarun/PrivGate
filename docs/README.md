# 📚 Documentation

⬅️ [Back to the main README](../README.md)

## PrivGate (the hackathon project)

| Page | Read it when |
| --- | --- |
| 🏗️ [ARCHITECTURE.md](ARCHITECTURE.md) | You want processes, threads, the ring and slot wiping, fail-closed rules, policies, the trust boundary and the heartbeat timing |
| ✅ [VALIDATION.md](VALIDATION.md) | You want AT-1 to AT-11 with status and real numbers, the failures we found and fixed, and the test environment |
| 📜 [INTERFACES.md](INTERFACES.md) | You need the exact flags, files, ports and JSON formats (the contract between the programs) |
| 🧠 [ML_MODEL.md](ML_MODEL.md) | You want the secret detector: features, training data, results, known errors |
| 🧪 [CODELAB.md](CODELAB.md) | You are new to QNX and want to build a resource manager and a supervisor in about 45 minutes |
| 📋 [TEAM_TODO.md](TEAM_TODO.md) | You are doing the Pi bring-up, the acceptance tests, the video and the submission |
| 🎬 [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md) | You are recording the 2:50 video |
| 📝 [DEVPOST.md](DEVPOST.md) | You are filling in the Devpost form |
| ⚖️ [THIRD_PARTY.md](../THIRD_PARTY.md) | You want the licences of everything we use |
| 📦 [BATCH_MODE.md](BATCH_MODE.md) | You want the original README of the base project (the batch sanitizer) |

Diagram: [images/architecture.svg](images/architecture.svg). Dashboard preview (mock data): [images/dashboard.jpg](images/dashboard.jpg).

## Original batch mode (before 2 Nov 2026)

Read them in this order. Each page ends with a ➡️ link to the next.

| # | Page | Read it when | Hardware needed |
| --- | --- | --- | --- |
| 01 | 🧠 [Concepts](01_concepts.md) | First: packets, layers, QNX messages, IOV, pulses, threads, shared memory | none |
| 02 | 🛠️ [Laptop setup](02_laptop_setup.md) | You want to build: Wireshark, QNX licence, SDP 8.0, Momentics, Pi image | laptop |
| 03 | 🔨 [Build and test](03_build_and_test.md) | `make host-test` (laptop only) and `make` (for the Pi) | laptop |
| 04 | 🦈 [Record with Wireshark](04_wireshark_recording.md) | You want your own capture: rules, 3 methods, filters, saving as pcap | laptop |
| 05 | 🍓 [Raspberry Pi setup](05_raspberry_pi_setup.md) | Flash QNX, fixed IPs, first boot, ping and ssh | Pi + cable |
| 06 | ▶️ [Run on the Pi](06_run_on_the_pi.md) | Server, client, monitor from a terminal; timeout; outputs back to Wireshark | Pi |
| 07 | 🖥️ [Momentics](07_momentics.md) | The same from the IDE: import, build, target, run configurations | Pi |
| 08 | 🎤 [Demo script](08_demo_script.md) | Showing it to someone, and requirement → file:line | Pi |
| 09 | 🧯 [Troubleshooting](09_troubleshooting.md) | Something does not work | any |

## 🖼️ Diagrams in `images/`

| File | Shows | Used in |
| --- | --- | --- |
| `block.png` | Laptop and Pi, the 3 programs, shared memory, qconn | [BATCH_MODE.md](BATCH_MODE.md) |
| `msglayout.png` | The SUBMIT and RESULT IOV layouts, the 32-byte frame descriptor, the pulse value | 01 |
| `dataflow.png` | Message sequence of one client run (11 steps) | 01 |
| `pipeline.png` | Flowchart of the L2, L3 and L4 threads | 01 |
| `timing.png` | The 3 threads working on 3 frames at once | 01 |
| `client.png` | Flowchart of `pkt_client` | [pkt_client](../pkt_client/README.md) |
| `server.png` | Flowchart of `pkt_server` | [pkt_server](../pkt_server/README.md) |

## 🗂️ Other READMEs

[examples/](../examples/README.md) · [tests/](../tests/README.md) · [tests/datasets/](../tests/datasets/README.md) · [common/](../common/README.md) · [pkt_server/](../pkt_server/README.md) · [pkt_client/](../pkt_client/README.md) · [pkt_monitor/](../pkt_monitor/README.md) · [demo_web/](../demo_web/README.md) · [demo_store/](../demo_store/README.md)

---

➡️ **Start:** [01 · Concepts](01_concepts.md)

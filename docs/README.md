# PrivGate documentation

[Back to the main README](../README.md)

```text
docs/
├── RUNBOOK.md        run the Pi demo from scratch: start, data, stop, troubleshooting
├── ARCHITECTURE.md   how it works: processes, threads, ring, fail closed, CAN bus
├── INTERFACES.md     the contract: CLI flags, /dev/privgw files, JSON formats
├── VALIDATION.md     acceptance tests AT-1 … AT-12 with real numbers
├── ML_MODEL.md       the on-device secret detector
├── CODELAB.md        build a QNX resource manager and supervisor yourself
├── hackathon/        team to-do list, video script, Devpost text
├── batch/            the original batch sanitizer (before 2 Nov 2026)
└── images/           diagrams, screenshots, logo, social preview
```

## PrivGate: the privacy gateway (Ethernet and CAN bus)

| Page | Read it when |
| --- | --- |
| [RUNBOOK.md](RUNBOOK.md) | You are at the bench with the Pi switched off and want it running: clock, start, dashboard, where the clean pcaps are, leak check, stop, troubleshooting |
| [ARCHITECTURE.md](ARCHITECTURE.md) | You want processes, threads, the ring and slot wiping, fail-closed rules, policies, the trust boundary, the heartbeat timing and the CAN bus path (section 9) |
| [INTERFACES.md](INTERFACES.md) | You need the exact flags (`-i`, `--can`, `-r`), files, ports and JSON formats (the contract between the programs) |
| [VALIDATION.md](VALIDATION.md) | You want AT-1 to AT-12 with status and real numbers, the failures we found and fixed, and the test environment |
| [ML_MODEL.md](ML_MODEL.md) | You want the secret detector: features, training data, results, known errors |
| [CODELAB.md](CODELAB.md) | You are new to QNX and want to build a resource manager and a supervisor in about 45 minutes |
| [THIRD_PARTY.md](../THIRD_PARTY.md) | You want the licences of everything we use |

## Hackathon (`hackathon/`)

| Page | Read it when |
| --- | --- |
| [TEAM_TODO.md](hackathon/TEAM_TODO.md) | You are doing the Pi bring-up, the CAN HAT on the Pi 4 (Part 7b), the acceptance tests, the video and the submission |
| [VIDEO_SCRIPT.md](hackathon/VIDEO_SCRIPT.md) | You are recording the video |
| [DEVPOST.md](hackathon/DEVPOST.md) | You are filling in the Devpost form |

## Original batch mode (`batch/`, before 2 Nov 2026)

[BATCH_MODE.md](batch/BATCH_MODE.md) is the original README of the base project (the batch sanitizer over QNX messages). Then read the guides in this order; each page ends with a link to the next.

| # | Page | Read it when | Hardware needed |
| --- | --- | --- | --- |
| 01 | [Concepts](batch/01_concepts.md) | First: packets, layers, QNX messages, IOV, pulses, threads, shared memory | none |
| 02 | [Laptop setup](batch/02_laptop_setup.md) | You want to build: Wireshark, QNX licence, SDP 8.0, Momentics, Pi image | laptop |
| 03 | [Build and test](batch/03_build_and_test.md) | `make host-test` (laptop only) and `make` (for the Pi) | laptop |
| 04 | [Record with Wireshark](batch/04_wireshark_recording.md) | You want your own capture: rules, 3 methods, filters, saving as pcap | laptop |
| 05 | [Raspberry Pi setup](batch/05_raspberry_pi_setup.md) | Flash QNX, fixed IPs, first boot, ping and ssh | Pi + cable |
| 06 | [Run on the Pi](batch/06_run_on_the_pi.md) | Server, client, monitor from a terminal; timeout; outputs back to Wireshark | Pi |
| 07 | [Momentics](batch/07_momentics.md) | The same from the IDE: import, build, target, run configurations | Pi |
| 08 | [Demo script](batch/08_demo_script.md) | Showing it to someone, and requirement → file:line | Pi |
| 09 | [Troubleshooting](batch/09_troubleshooting.md) | Something does not work | any |

## Images (`images/`)

| File | Shows | Used in |
| --- | --- | --- |
| `logo.svg` | The PrivGate mark: lines of text pass a yellow gate post, the personal value leaves as a black bar | [main README](../README.md) |
| `architecture.svg`, `architecture.png` | Three steps: raw traffic (Ethernet, CAN), masking at the edge (Privacy Gateway, watchdog, control files, dashboard server on QNX 8.0), sharing clean logs and the dashboard. General labels, no file names; the PNG (3200 × 1800) is for Devpost and the video | [main README](../README.md), [ARCHITECTURE.md](ARCHITECTURE.md) |
| `dashboard.jpg` | The dashboard against the real gateway on a laptop (1440 × 1100) | [main README](../README.md) |
| `social-preview.png` | 1280 × 640 card for the GitHub social preview and the Devpost thumbnail | repository settings, Devpost |
| `block.png` | Laptop and Pi, the 3 programs, shared memory, qconn | [BATCH_MODE.md](batch/BATCH_MODE.md) |
| `msglayout.png` | The SUBMIT and RESULT IOV layouts, the 32-byte frame descriptor, the pulse value | batch 01 |
| `dataflow.png` | Message sequence of one client run (11 steps) | batch 01 |
| `pipeline.png` | Flowchart of the L2, L3 and L4 threads | batch 01 |
| `timing.png` | The 3 threads working on 3 frames at once | batch 01 |
| `client.png` | Flowchart of `pkt_client` | [pkt_client](../pkt_client/README.md) |
| `server.png` | Flowchart of `pkt_server` | [pkt_server](../pkt_server/README.md) |

## Folder READMEs

[pkt_gateway/](../pkt_gateway/README.md) | [privgw_sup/](../privgw_sup/README.md) | [privgw_web/](../privgw_web/README.md) | [common/](../common/README.md) | [tools/](../tools/README.md) | [tests/](../tests/README.md) | [tests/datasets/](../tests/datasets/README.md) | [examples/](../examples/README.md) | [pkt_server/](../pkt_server/README.md) | [pkt_client/](../pkt_client/README.md) | [pkt_monitor/](../pkt_monitor/README.md) | [demo_web/](../demo_web/README.md) | [demo_store/](../demo_store/README.md)

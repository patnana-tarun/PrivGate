# QNX Packet Sanitizer (the original batch mode)

> This is the original README of the base project, kept as it was before 2 Nov 2026. PrivGate, the streaming gateway built on top of it, is described in the [main README](../../README.md).


**Strip the network headers off a Wireshark capture and hide every secret inside it, on a Raspberry Pi running the QNX real-time OS.**

![QNX](https://img.shields.io/badge/QNX-SDP%208.0-blue)
![Raspberry Pi 4](https://img.shields.io/badge/Raspberry%20Pi-4-c51a4a)
![Language](https://img.shields.io/badge/language-C-555555)
![Wireshark](https://img.shields.io/badge/Wireshark-pcap-1679a7)
![Tests](https://img.shields.io/badge/laptop%20tests-make%20host--test-brightgreen)

A **client** program reads a capture file and sends it to a **server** program with QNX message passing.
Three server threads remove the Ethernet, IPv4 and TCP/UDP headers, one layer each.
They also mask passwords, cookies, tokens, e-mail names and card numbers.
The server tells the client "done" with a **pulse**, and a third program shows live statistics from **shared memory**.

---

## What it does, in one picture

The same login packet, before and after (from [`examples/07_web_login`](../../examples/07_web_login/)):

| | Payload of packet 26 |
| --- | --- |
| **Input** (what Wireshark recorded) | `email=alice%40example.com&password=Secret123` |
| **Output** (what the QNX server returns) | `email=*****%40example.com&password=*********` |

And the 66 header bytes in front of it (MAC addresses, IP addresses, ports) all become `00`.

![Block diagram: laptop with Wireshark and Momentics, Raspberry Pi with pkt_client, pkt_server and pkt_monitor](../images/block.png)

---

## Read in this order (beginners start here)

You do **not** need a Raspberry Pi for steps 1–4. Each page ends with a link to the next one.

| # | Read | What you get from it |
| --- | --- | --- |
| 1 | This README | What the project is and where everything lives |
| 2 | [docs/batch/01_concepts.md](01_concepts.md) | Packets, layers and the QNX ideas used (messages, IOV, pulses, threads, shared memory), explained simply |
| 3 | [examples/README.md](../../examples/README.md) | 10 ready-made captures with their results. Open them in Wireshark and compare |
| 4 | [docs/batch/02_laptop_setup.md](02_laptop_setup.md) | Install Wireshark, the QNX SDP 8.0 and Momentics on Ubuntu |
| 5 | [docs/batch/03_build_and_test.md](03_build_and_test.md) | Build the 3 programs and test the packet logic on the laptop |
| 6 | [docs/batch/04_wireshark_recording.md](04_wireshark_recording.md) | Record your own capture the right way (pcap, not pcapng) |
| 7 | [docs/batch/05_raspberry_pi_setup.md](05_raspberry_pi_setup.md) | Flash QNX onto the Pi and connect it with one Ethernet cable |
| 8 | ▶ [docs/batch/06_run_on_the_pi.md](06_run_on_the_pi.md) | Run server, client and monitor on the Pi from a terminal |
| 9 | [docs/batch/07_momentics.md](07_momentics.md) | The same, from the Momentics IDE (build, upload, run, consoles) |
| 10 | Code tour: [common](../../common/README.md) → [pkt_server](../../pkt_server/README.md) → [pkt_client](../../pkt_client/README.md) → [pkt_monitor](../../pkt_monitor/README.md) | How each source file works |
| 11 | [docs/batch/08_demo_script.md](08_demo_script.md) | A 5-minute demo and where each requirement is in the code |
| 12 | [docs/batch/09_troubleshooting.md](09_troubleshooting.md) | Every error we hit, and the fix |

Extras when you need them: [tests/](../../tests/README.md) (laptop tests and capture generators), [demo_web/](../../demo_web/README.md) and [demo_store/](../../demo_store/README.md) (two local websites to capture live logins), [docs/README.md](../README.md) (all docs in one list).

---

## Quick start: try it on any Linux laptop (no QNX, no Pi)

```sh
git clone <this repository> qnx-packet-sanitizer
cd qnx-packet-sanitizer
sudo apt install build-essential wireshark     # gcc + make + Wireshark
make host-test                                 # runs the 3 layer threads on a test capture
```

The last lines must say `[test] ALL CHECKS PASSED` and `[stats-test] ALL CHECKS PASSED`.
Then open an input and its output side by side:

```sh
wireshark examples/07_web_login/web_login.pcap &
wireshark examples/07_web_login/output_masked.pcap &
```

Type `http.request.method == "POST"` in both windows and compare packet 26. 

## The real thing: on the Raspberry Pi

```sh
make                                           # cross-compiles for the Pi (needs the QNX SDP)
scp build/pkt_* examples/01_real_capture_dns/input.pcap qnxuser@10.0.0.1:/tmp/
ssh qnxuser@10.0.0.1 /tmp/pkt_server           # window 1: the server waits
ssh qnxuser@10.0.0.1 /tmp/pkt_client /tmp/input.pcap 7 3   # window 2: send, wait for the pulse, print
```

Full steps: [docs/batch/05_raspberry_pi_setup.md](05_raspberry_pi_setup.md) and [docs/batch/06_run_on_the_pi.md](06_run_on_the_pi.md).

---

## What is in this repository, and why

| Folder | What is inside | Why it exists |
| --- | --- | --- |
| [`common/`](../../common/README.md) | `pkt_common.h`, `pkt_layers.c/.h`, `pkt_stats.c/.h` | Code both programs need: the message format (so client and server always agree), the layer parser + sanitizer, and the shared-memory statistics |
| [`pkt_server/`](../../pkt_server/README.md) | `server.c`, `layer_pipeline.c/.h` | The QNX server: receives the job, runs the 3 layer threads, sends the pulse, returns the result |
| [`pkt_client/`](../../pkt_client/README.md) | `client.c`, `pcap_batch.c/.h` | The QNX client: reads the `.pcap`, sends it, waits, prints before/after, writes 2 output captures |
| [`pkt_monitor/`](../../pkt_monitor/README.md) | `monitor.c` | Live statistics viewer. Shows that shared memory works without any message |
| [`tests/`](../../tests/README.md) | Laptop tests, capture generators, `sample.pcap`, `datasets/` | Check the logic without QNX, and re-create every demo capture |
| [`examples/`](../../examples/README.md) | 10 folders, each = input capture + `output_masked.pcap` + `output_stripped.pcap` + console log | See the results without building anything |
| [`demo_web/`](../../demo_web/README.md) | A tiny plain-HTTP "demo shop" (port 8080) | Make a login on your own laptop and catch it in Wireshark |
| [`demo_store/`](../../demo_store/README.md) | A realistic fake online store (port 8081) | A longer, natural-looking visit: sign in, checkout, account, API |
| [`docs/`](../README.md) | The step-by-step guides + diagrams | Everything from "install" to "demo" |
| `Makefile` | Build rules | `make`, `make host-test`, `make examples`, `make clean`. Momentics uses it too |
| `.project`, `.cproject`, `.settings/` | Eclipse/Momentics project files | So Momentics can import this folder directly ([docs/batch/07_momentics.md](07_momentics.md)) |

`build/` is **not** in the repository: `make` (or Momentics **Build**) creates it.

---

## Project requirements and where they are met

| # | Requirement | How |
| --- | --- | --- |
| 1 | QNX message API | `MsgSendv`, `MsgReceive`, `MsgReadv`, `MsgReplyv`, `MsgDeliverEvent` |
| 2 | Client–server | Two separate programs, `pkt_client` and `pkt_server` |
| 3 | IOV transfer | 3-part IOV both ways: header + packet table + packet bytes |
| 4 | Payload ≥ 64 KB | The client repeats a small capture until the batch is ≥ 64 KB; the server refuses less |
| 5 | Common header | `common/pkt_common.h`, included by both programs |
| 6 | Comments and names | A header comment in every file and function |
| 7 | 10 s connect timeout | The client retries `name_open` for 10 s, then stops with a clear message |
| 8 | Return values checked | Every system call is checked; it retries or prints an error |
| 9 | Connect by name | `name_attach("pkt_sanitizer")` / `name_open("pkt_sanitizer")` |
| 10 | Asynchronous reply | The server signals "job done" with a pulse (`MsgDeliverEvent`) |
| + | Threads | 3 POSIX threads in a pipeline, one mutex + one condition variable |
| + | Shared memory | `shm_open` + `mmap` + a process-shared mutex, read by `pkt_monitor` |

File and line numbers for each: [docs/batch/08_demo_script.md](08_demo_script.md#where-each-requirement-is-in-the-code).

## What the sanitizer hides

| Kind | Example in | Example out |
| --- | --- | --- |
| Password fields (`password=`, `passwd=`, `pwd=`, `pass=`, any capital letters) | `password=Secret123` | `password=*********` |
| Card security code (`cvv=`, `cvc=`) | `cvv=123` | `cvv=***` |
| Headers `Authorization:`, `Cookie:`, `Set-Cookie:` | `Authorization: Basic YWxp…` | `Authorization: **********` |
| E-mail user names (domain kept), also `%40` form | `dave@example.org` | `****@example.org` |
| Card numbers, 13–19 digits, spaces / dashes / `+` (last 4 kept) | `5500-0000-0000-0004` | `****-****-****-0004` |

Packets the server cannot read safely (ARP, IPv6, ICMP, bad checksum, bad length…) are **rejected** and wiped after their headers, so nothing unchecked leaves.

## Known limits (on purpose, and documented)

- HTTPS payload is encrypted, so there is nothing readable to mask. Use plain HTTP for demos.
- JSON (`"password": "x"`) and FTP (`PASS x`) are not recognised.
- Frames longer than 9,216 bytes are cut to 9,216; at most 2,048 frames and 1 MB per batch.
- TCP/UDP checksums in `output_masked.pcap` are not recalculated, so Wireshark marks them as wrong.
- A key that ends in `pass=` (for example `compass=north`) is masked too. That errs on the safe side.

## What you need

| Item | Notes |
| --- | --- |
| Laptop | Ubuntu 24.04 LTS, 64-bit x86, about 15 GB free disk |
| QNX SDP 8.0 + Momentics | Free non-commercial licence from qnx.com ([docs/batch/02_laptop_setup.md](02_laptop_setup.md)) |
| Raspberry Pi 4 | 2, 4 or 8 GB model, microSD card **16 GB or larger**, 5.1 V / 3 A USB-C supply |
| Ethernet cable | Laptop ↔ Pi directly (a USB-Ethernet adapter is fine) |
| Wireshark | To record captures and look at the results |

## About the data in this repository

Every capture here contains **made-up data only**: `example.com` / `example.org` addresses, test card numbers such as `4111 1111 1111 1111`, and passwords like `Secret123`.
The one real capture (`examples/01_real_capture_dns/input.pcap`) holds only DNS look-ups and connection set-ups from a lab laptop.
If you record your own captures, use fake logins: a capture keeps whatever you typed.

## Publishing your own copy on GitHub

The folder is ready to push as it is. `.gitignore` already leaves out everything that a build re-creates (`build/`, `*.o`, `*.core`, `__pycache__/`), Momentics workspace data, logs and archives.

```sh
cd qnx-packet-sanitizer
git init -b main                 # skip if the folder is already a repository
git add .
git status                       # check: no build/ folder, no *.core, no *.zip
git commit -m "QNX Packet Sanitizer"
git remote add origin https://github.com/<you>/qnx-packet-sanitizer.git
git push -u origin main
```
The `output_*.pcap` and `laptop_run.txt` files in `examples/` are **meant** to be committed: they are the results that go with each input capture.

---

**Next:** [docs/batch/01_concepts.md](01_concepts.md), the ideas behind the project in plain words.

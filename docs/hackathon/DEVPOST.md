# Devpost text (paste-ready)

Category: Automotive & Mobility. Title: **PrivGate: real-time privacy filter for vehicle data loggers, on QNX 8.0**. Tagline: **Test benches record everything. PrivGate records everything except the person.** Word count of the text between the lines below: about 1,150 (Devpost sets no limit; check with `wc -w` after editing).

---

## Inspiration

Vehicle test benches log CAN, MQTT, HTTP and UDP traffic for weeks. The same files travel to suppliers, cloud storage and laptops, and they contain driver ids, VINs, GPS positions and credentials. Cleaning files afterwards is too late: raw copies already exist. We wanted the filter in the logging path, on the edge, on a real-time OS.

## What it does

PrivGate taps a bench network on a Raspberry Pi 4 running QNX 8.0. It captures frames live, masks personal data (passwords, tokens, e-mail, phone, cards, driver ids, VIN serials, GPS precision) and writes only masked frames to rolling pcap files that Wireshark opens. Speeds, temperatures and fault codes stay readable. A 33-feature on-device model also masks secret-looking values under keys it has never seen. Three policies (lenient, standard, strict) switch live with `echo strict > /dev/privgw/policy` or a dashboard button. Anything it cannot inspect is wiped, never passed through. If the gateway crashes or hangs, a supervisor restarts it.

It also taps the CAN bus. On a Raspberry Pi 4 with a two-channel MCP2515 CAN HAT, the gateway drives the controller itself in listen-only mode, so it never transmits on the vehicle bus. It masks VINs in OBD-II and UDS diagnostics (reassembling ISO-TP on the fly, also CAN FD and 29-bit ids), UDS security-access seeds and keys, J1939 vehicle position, VIN and driver id, and signals named in a per-id rule file. Under the strict policy, any CAN id it does not know is wiped. The clean file still opens in Wireshark's CAN, ISO-TP, UDS and J1939 dissectors.

## How we built it

Four parts: `privgw` (capture, ring of 1024 slots, L2/L3/L4 threads at priority 20, writer at 12; raw data exists only here, and slots are zeroed after writing), `privgw-sup` (supervisor), `privgw-web` (dashboard, sees clean data only) and the `/dev/privgw` resource manager. The simulator on a laptop sends a fake fleet with planted canary secrets; a checker scans every stored file for them.

| QNX feature | API | File |
| --- | --- | --- |
| Live capture on io-sock | `/dev/bpf`, `BIOCSETIF` | `pkt_gateway/src/capture_bpf.c` |
| Files as an interface | resource manager: `resmgr_attach`, `iofunc_*` | `pkt_gateway/src/resmgr_qnx.c` |
| Find the supervisor | `name_attach` / `name_open` | `privgw_sup/src/supervisor.c`, `pkt_gateway/src/heartbeat_client.c` |
| Heartbeat | pulses: `MsgSendPulse`, `SIGEV_PULSE` timer | same two files |
| Real-time priorities (at most 63) | `SCHED_RR`, capture 21 above pipeline 20 above writer 12 | `pkt_gateway/src/gw_pipeline.c` |
| CAN without a driver: MCP2515 on SPI0 | `mmap_device_memory`, `ThreadCtl(_NTO_TCTL_IO)` | `pkt_gateway/src/capture_mcp2515.c` |
| CAN through the QNX CAN driver | `devctl(CAN_DEVCTL_RX_FRAME_RAW_NOBLOCK)` | `pkt_gateway/src/capture_qnxcan.c` |
| Timing | `ClockCycles` | `common/pg_lat.c` |
| Restart | `posix_spawn` | `privgw_sup/src/supervisor.c` |
| Original batch mode | `MsgSendv` / IOV, `shm_open` | `pkt_server/src/server.c`, `common/pkt_stats.c` |

## Build and run

QNX SDP 8.0, toolchain `qcc -Vgcc_ntoaarch64le`, target Raspberry Pi 4 (Ethernet, and CAN with an MCP2515 CAN HAT) on the QNX 8.0 Quick Start Target Image. `make` builds the QNX binaries; `tools/pi/deploy.sh` copies them and `tools/pi/demo_up.sh` starts the demo. Laptop-only replay: `make host && make host-test`. Full steps are in the README.

## What we built during the hackathon

PrivGate grew out of a team member's batch sanitizer, QNX Packet Sanitizer (QNX message passing, written before 2 November 2026; the "Original batch mode" row). During the hackathon we added everything else: the live gateway, rules engine, on-device model, supervisor, resource manager, dashboard, CAN capture and masking, the simulators, the leak checker and all tests. The README lists old and new files side by side.

## Results

On the Raspberry Pi 4 with QNX 8.0 (live capture on `genet0`):

- First live run, standard policy (13 Dec 2026): 4,731 frames, 0 drops; 0 of 6,319 planted fake secrets leaked, 0 of 94 decoys changed.
- Strict policy (14 Dec 2026): our own attacks on the Pi found 5 leaks (gzip body, UTF-16 JSON, integer GPS, VIN in a DNS name, a token under an unknown key); all 5 fixed, then 0 of 16,318 planted secrets reached the disk and 0 of 95 harmless look-alike values changed.
- Recovery on QNX (14 Dec 2026): 5 of 5 `kill -9` recovered in 371–592 ms, 5 of 5 hangs in 417–422 ms.
- Still pending on the Pi: latency under CPU load, the full 10 + 10 fault test, the 2-hour soak and the CAN HAT run.

On an x86 laptop (replay mode):

- End-to-end canary leak check: 0 of 32,993 injected fake-secret checks leaked and 0 of 68 decoy checks changed, across 4 canary datasets × 3 policies (laptop replay, `make host-test-e2e`). Our own test first found 336 leaks at the standard policy; every one became a regression test and was fixed.
- Stream tests: 63 of 63 pass, also clean under TSan and ASan/UBSan.
- Rules engine: 1,340 split positions (a secret cut across two TCP segments), 200,000 fuzz iterations, plus 2 million under ASan.
- Supervisor: 10 `kill -9` and 10 `kill -STOP`, all recovered; max downtime 202 ms (default backoff of 200 ms).
- Throughput: about 150,000 frames in 0.7 s, 13 MB RSS.
- CAN: 0 of 732 canary checks leaked (VIN, GPS, driver id, seed and key, searched in reassembled ISO-TP and J1939 messages), 0 of 25 decoy checks changed, 2 CAN datasets × 3 policies; 200,000 random CAN records never changed a header; a live capture through a simulated USB-CAN adapter passes too.
- Model: 631 ns per call (median); C and Python agree on 10,000 of 10,000 samples; on held-out secret families, recall 0.928 and false-positive rate 0.061 at threshold 0.50.

## Challenges

Secrets split across TCP segments, and values our tests did not expect. Our canary tests found real leaks (an HTML input value, a VIN whose maker code contains Q, hex secrets) and false positives (UUIDs masked, a device name `bench-07` scoring 0.689, now 0.378). We fixed each and added a test; we publish the list in `docs/VALIDATION.md`. The QNX-only code could not be compiled until we had the SDP; since 13 Dec it builds with `qcc` without warnings, and the first live run on the Pi found two capture bugs no laptop test could reach (io-sock delivers nothing to a `/dev/bpf` reader without a filter; the record header is 26 bytes), both fixed. On CAN, a VIN is spread over three frames and the pipeline handles one frame at a time, so the mask plan is decided in the first frame and applied to the following ones as they pass; a frame whose message start was lost is wiped. A listening CAN node never acknowledges frames, so on a two-node desk bus nothing would arrive: the HAT's second controller acknowledges instead, and the capture chip stays silent.

## What we learned

A heartbeat is only useful if it proves progress: ours is sent only when all five stages moved. A resource manager gets access control from mode bits for free. A small linear model, exported to C, beats bigger models on families it never saw. Honest numbers (including bad ones) are more useful than round ones.

## Limits

A tap, not in-line; not safety-certified. IPv4, MQTT 3.1.1 and HTTP/JSON/UDP text only; CAN signals outside diagnostics and J1939 need a rule per id, and unmasked signals such as speed traces can still re-identify a driver; the MCP2515 is classic CAN only; no full TCP reassembly; TLS cannot be read (dropped under strict). The model is trained on synthetic data and misses about 7 % of held-out secrets. Pi results pending. Masking reduces exposure; it is not proof that a log holds no personal data.

## What's next

In-line mode with two ports; SOME/IP and DoIP decoding; CAN rules from DBC files and a CAN FD HAT; full TCP reassembly, MQTT 5 and IPv6; keyed VIN pseudonyms and policy files; QNX security policies and adaptive partitioning; evaluation on real bench captures.

## Built with

QNX 8.0, C, io-sock, bpf, resource manager, Raspberry Pi, CAN bus, MCP2515, SocketCAN, ISO-TP, J1939, Python, scikit-learn, MQTT, Wireshark

---

Links to add in the form: repository, YouTube video, `docs/ARCHITECTURE.md`, `docs/VALIDATION.md`, `docs/CODELAB.md`. Thumbnail: `docs/images/social-preview.png` (1280 × 640; also set it as the GitHub social preview under Settings, General). Gallery: `docs/images/dashboard.jpg` and `docs/images/architecture.svg`.

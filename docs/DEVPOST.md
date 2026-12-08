# Devpost text (paste-ready)

Category: Automotive & Mobility. Title: **PrivGate: real-time privacy filter for vehicle data loggers, on QNX 8.0**. Tagline: **Test benches record everything. PrivGate records everything except the person.** Word count of the text between the lines below: under 900 (check with `wc -w` after editing; fill the two markers first).

---

## Inspiration

Vehicle test benches log CAN, MQTT, HTTP and UDP traffic for weeks. The same files travel to suppliers, cloud storage and laptops, and they contain driver ids, VINs, GPS positions and credentials. Cleaning files afterwards is too late: raw copies already exist. We wanted the filter in the logging path, on the edge, on a real-time OS.

## What it does

PrivGate taps a bench network on a Raspberry Pi 5 running QNX 8.0. It captures frames live, masks personal data (passwords, tokens, e-mail, phone, cards, driver ids, VIN serials, GPS precision) and writes only masked frames to rolling pcap files that Wireshark opens. Speeds, temperatures and fault codes stay readable. A 33-feature on-device model also masks secret-looking values under keys it has never seen. Three policies (lenient, standard, strict) switch live with `echo strict > /dev/privgw/policy` or a dashboard button. Anything it cannot inspect is wiped, never passed through. If the gateway crashes or hangs, a supervisor restarts it.

## How we built it

Four parts: `privgw` (capture, ring of 1024 slots, L2/L3/L4 threads at priority 20, writer at 12; raw data exists only here, and slots are zeroed after writing), `privgw-sup` (supervisor), `privgw-web` (dashboard, sees clean data only) and the `/dev/privgw` resource manager. The simulator on a laptop sends a fake fleet with planted canary secrets; a checker scans every stored file for them.

| QNX feature | API |
| --- | --- |
| Live capture on io-sock | `/dev/bpf`, `BIOCSETIF` |
| Files as an interface | resource manager: `resmgr_attach`, `iofunc_*` |
| Find the supervisor | `name_attach` / `name_open` |
| Heartbeat | pulses: `MsgSendPulse`, `SIGEV_PULSE` timer |
| Real-time priorities (at most 63) | `SCHED_RR`, capture 21 above pipeline 20 above writer 12 |
| Timing | `ClockCycles` |
| Restart | `posix_spawn` |
| Original batch mode | `MsgSendv` / IOV, `shm_open` |

## Results

All measured on an x86 laptop in replay mode. **Raspberry Pi numbers are pending.**

- End-to-end canary leak check: 0 of 32,993 injected fake-secret checks leaked and 0 of 68 decoy checks changed, across 4 canary datasets × 3 policies (laptop replay, `make host-test-e2e`). Our own test first found 336 leaks at the standard policy; every one became a regression test and was fixed.
- Stream tests: 55 of 55 pass, also clean under TSan and ASan/UBSan.
- Rules engine: 1,340 split positions (a secret cut across two TCP segments), 200,000 fuzz iterations, plus 2 million under ASan.
- Supervisor: 10 `kill -9` and 10 `kill -STOP`, all recovered; max downtime about 200 ms (default backoff).
- Throughput: about 150,000 frames in 0.7 s, 13 MB RSS.
- Model: 631 ns per call; C and Python agree on 10,000 of 10,000 samples; on held-out secret families, recall 0.928 and false-positive rate 0.061 at threshold 0.50.

## Challenges

Secrets split across TCP segments, and values our tests did not expect. Our canary tests found real leaks (an HTML input value, a VIN whose maker code contains Q, hex secrets) and false positives (UUIDs masked, a device name `bench-07` scoring 0.689, now 0.378). We fixed each and added a test; we publish the list in `docs/VALIDATION.md`. The QNX-only code could not be compiled on our laptops (no SDP), so it is first built on the Pi; we say so openly.

## What we learned

A heartbeat is only useful if it proves progress: ours is sent only when all five stages moved. A resource manager gets access control from mode bits for free. A small linear model, exported to C, beats bigger models on families it never saw. Honest numbers (including bad ones) are more useful than round ones.

## Limits

A tap, not in-line; not safety-certified. IPv4, MQTT 3.1.1 and HTTP/JSON/UDP text only; no full TCP reassembly; TLS cannot be read (dropped under strict). The model is trained on synthetic data and misses about 7 % of held-out secrets. Pi results pending. Masking reduces exposure; it is not proof that a log holds no personal data.

## What's next

In-line mode with two ports; SOME/IP and DoIP decoding; full TCP reassembly, MQTT 5 and IPv6; keyed VIN pseudonyms and policy files; QNX security policies and adaptive partitioning; evaluation on real bench captures.

## Built with

QNX 8.0, C, io-sock, bpf, resource manager, Raspberry Pi, Python, scikit-learn, MQTT, Wireshark

---

Links to add in the form: repository, YouTube video, `docs/ARCHITECTURE.md`, `docs/VALIDATION.md`, `docs/CODELAB.md`. Thumbnail: `docs/images/architecture.svg` (export as PNG).

# 📨 pkt_client/ · The QNX client

⬅️ [Main README](../README.md) · 🗂️ Code tour: [common](../common/README.md) → [pkt_server](../pkt_server/README.md) → **pkt_client** → [pkt_monitor](../pkt_monitor/README.md)

**Why this folder exists:** this program turns a Wireshark capture into one big message, sends it, waits for the pulse, collects the result, shows what changed, and saves it for Wireshark.

| File | What it does |
| --- | --- |
| `src/client.c` | Connect (10 s timeout), pulse event, SUBMIT, wait, FETCH, print, write outputs, read statistics |
| `src/pcap_batch.c/.h` | Read `.pcap` files into a batch, grow it to 64 KB, break packets on purpose, write `.pcap` files |

Build: `make` → `build/pkt_client`.
Usage on the Pi: `./pkt_client <capture.pcap> [packet_no] [fault_count | all]` (details in [docs/06_run_on_the_pi.md](../docs/06_run_on_the_pi.md#the-arguments)).

---

## 🔄 What the client does

![Client flowchart: read the capture, build the batch, inject faults, find the server within 10 s, register the pulse, send, wait, fetch, display, write, read statistics](../docs/images/client.png)

| # | Step | Function | QNX call |
| --- | --- | --- | --- |
| 1 | Load the capture; repeat it until ≥ 64 KB | `batch_load_from_pcap` | – |
| 2 | Optionally break IPv4 checksums (`3`) or one packet per reject reason (`all`) | `batch_inject_faults`, `batch_inject_every_reason` | – |
| 3 | Keep an untouched copy for the before/after view | `batch_clone` | – |
| 4 | Find the server, retry every 0.5 s for 10 s | `connect_to_server` | `name_open` |
| 5 | Private channel + pulse event, registered with the server | `setup_done_event` | `ChannelCreate`, `SIGEV_PULSE_INIT`, `MsgRegisterEvent` |
| 6 | Send header + frame table + frames as **one 3-part IOV**; get a job id back at once | `send_with_retry` | `MsgSendv` |
| 7 | Wait for the "done" pulse (max 30 s) | `wait_for_done_pulse` | `MsgReceivePulse` |
| 8 | FETCH: the reply lands straight in a 3-part IOV | `send_with_retry` | `MsgSendv` |
| 9 | Print the chosen packet: input bytes, 3 layers, output bytes | `print_showcase` | – |
| 10 | One line per packet + the rejected list | `print_summary`, `print_rejected_list` | – |
| 11 | Write `output_stripped.pcap` and `output_masked.pcap` **next to the input file** | `batch_write_pcap`, `batch_restore_headers` | – |
| 12 | Read the server's statistics from shared memory (no message) | `print_shared_stats` | `shm_open`, `mmap` |

## 📦 pcap_batch.c, the capture file helper

| Function | Job |
| --- | --- |
| `batch_load_from_pcap` | Check the file is classic pcap with Ethernet frames; copy each frame 8-byte aligned into one buffer with a 32-byte descriptor; cut frames over 9,216 bytes; repeat the capture to reach 64 KB |
| `batch_inject_faults` | Invert the IPv4 checksum of N evenly spaced frames |
| `batch_inject_every_reason` | Break one plain packet (no data, never the one shown) for each of the 7 reasons |
| `batch_restore_headers` | Put the original headers back on the sanitized frames, for `output_masked.pcap` |
| `batch_write_pcap` | Write a batch as a classic pcap |

These have no QNX calls, so `tests/test_pipeline.c` uses them on the laptop.

## 📤 The two output files

| File | Headers | Payload |
| --- | --- | --- |
| `output_stripped.pcap` | all `00`, exactly as returned | masked |
| `output_masked.pcap` | originals put back | masked |

They are written in the folder of the input capture, because Momentics starts programs in `/`, where the client may not write.

---

➡️ **Next:** [pkt_monitor/README.md](../pkt_monitor/README.md)

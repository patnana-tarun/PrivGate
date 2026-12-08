# 🎤 08 · Demo script (about 5 minutes)

⬅️ [07 · Momentics](07_momentics.md) · 📚 [All docs](README.md)

A tested order for showing the project to an audience, and where every requirement lives in the code.

---

## 🧳 Before the audience arrives

- [ ] Pi connected with the cable and powered on for at least 1 minute; `ping -c 2 10.0.0.1` gets 2 replies.
- [ ] Programs and captures copied to `/tmp` on the Pi ([06](06_run_on_the_pi.md), step 1). Do it again if the Pi rebooted.
- [ ] `examples/01_real_capture_dns/input.pcap` open in Wireshark, packet **7** selected, Packet Details expanded.
- [ ] Three terminal windows (or Momentics consoles): server, client, monitor.

## 🎬 The demo, step by step

| # | Time | Do | Say |
| --- | --- | --- | --- |
| 1 | 30 s | **Wireshark:** packet 7 (DNS query for `crl3.digicert.com`): Details, Bytes, packet diagram | "This is the input: three headers and a DNS question." |
| 2 | 30 s | **Window 1:** `/tmp/pkt_server`. **Window 3:** `/tmp/pkt_monitor` | "The server registers a name and waits. The monitor only reads shared memory." |
| 3 | 1 min | **Window 2:** `/tmp/pkt_client /tmp/input.pcap 7 3` | "One message with a 3-part IOV, at least 64 KB. The server answers at once; the result comes after a pulse." |
| 4 | 1 min | Put the client's packet 7 next to Wireshark | "Every field matches. In the output, the 42 header bytes are 00." |
| 5 | 30 s | Point at the summary: 3 × `bad IP checksum`; window 1: the 3 layer threads | "We broke 3 checksums; the L3 thread rejected exactly those." |
| 6 | 30 s | `/tmp/pkt_client /tmp/sample.pcap 2 0` (or `web_login.pcap 26 0`) | "`password=Secret123` becomes `password=*********`." |
| 7 | 30 s | `/tmp/pkt_client /tmp/malformed.pcap 12 0` | "All 7 reject reasons. A frame we cannot read safely is wiped: nothing unchecked leaves." |
| 8 | 30 s | Ctrl+C the server, run the client again | "It retries for 10 seconds, then stops with a clear message." |
| 9 | opt. | Copy `/tmp/output_masked.pcap` back, open next to the input | "Proof outside our program: Wireshark shows the masked secrets." |

🎭 **Live login variant:** record a login on `demo_web/` in front of the audience ([04 · Record with Wireshark](04_wireshark_recording.md), method B), then send that capture. Backup if it fails: `/tmp/web_demo.pcap 52 0`.

What to say about it: *"Over plain HTTP anyone on the path can read a login, as Wireshark just showed. Our QNX server removes the headers and masks the e-mail, password and cookie before the capture is stored or shared."*

---

## 📍 Where each requirement is in the code

| # | Requirement | Where |
| --- | --- | --- |
| 1 | QNX message API | `client.c:172` MsgSendv, `server.c:390` MsgReceive, `server.c:250` MsgReadv, `server.c:339` MsgReplyv, `server.c:195` MsgDeliverEvent |
| 2 | Client–server | `pkt_client/`, `pkt_server/` (two programs) |
| 3 | IOV transfer | `client.c:492-494` 3-part send IOV; `server.c:334-339` 3-part reply IOV; `server.c:248-250` MsgReadv into 2 IOV parts |
| 4 | Payload ≥ 64 KB | `pkt_common.h:49` MIN_PAYLOAD_BYTES; `pcap_batch.c:275` repeat until 64 KB; `server.c:228` refuses less |
| 5 | Common header | `common/pkt_common.h`, included at `client.c:40` and `server.c:38` |
| 6 | Comments, names | A header comment in every file and function |
| 7 | 10 s timeout | `pkt_common.h:46` CONNECT_TIMEOUT_SEC; `client.c:110` |
| 8 | Return values checked | For example `server.c:392`, `client.c:173`, `layer_pipeline.c:49` |
| 9 | name_open | `client.c:103` name_open("pkt_sanitizer"); `server.c:362` name_attach |
| 10 | Async response by event | `client.c:136` SIGEV_PULSE_INIT; `server.c:195` MsgDeliverEvent; `client.c:212` MsgReceivePulse |
| + | Threads | `layer_pipeline.c:272` pthread_create (3 threads); `layer_pipeline.c:38-39` mutex + condition variable |
| + | Shared memory | `pkt_stats.c:32` shm_open, `pkt_stats.c:42` ftruncate, `pkt_stats.c:18` mmap, `pkt_stats.c:60` PTHREAD_PROCESS_SHARED; created at `server.c:378`, read at `client.c:384` and `monitor.c:99` |

(`client.c` = `pkt_client/src/client.c`, `server.c` and `layer_pipeline.c` = `pkt_server/src/…`, `pkt_*.{c,h}` = `common/…`, `monitor.c` = `pkt_monitor/src/monitor.c`.)

## ❓ Questions people ask

| Question | Short answer |
| --- | --- |
| Why message passing and not shared memory for the packets? | The kernel copies the message straight into the server, and the client is blocked until the reply, so no locking is needed. Shared memory fits the statistics: many readers, no answer needed. |
| Why a pulse and not just a reply? | The reply comes at once with a job id, so the client is free while the server works. The pulse is the asynchronous "done" signal. |
| Why 3 threads? | One per layer, as a pipeline: while L4 handles frame 1, L3 handles frame 2 and L2 frame 3. |
| What if a packet is broken? | The layer that finds the problem rejects it; its data is wiped after the headers. |
| Does it work on HTTPS? | It strips the headers, but the payload is encrypted, so there is nothing to mask. |

---

➡️ **Next:** [09 · Troubleshooting](09_troubleshooting.md)

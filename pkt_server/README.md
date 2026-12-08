# 🖧 pkt_server/ · The QNX server

⬅️ [Main README](../README.md) · 🗂️ Code tour: [common](../common/README.md) → **pkt_server** → [pkt_client](../pkt_client/README.md) → [pkt_monitor](../pkt_monitor/README.md)

**Why this folder exists:** this program does the real work. It waits for jobs, strips and sanitizes every frame with 3 threads, tells the client when it is done, and returns the result.

| File | What it does |
| --- | --- |
| `src/server.c` | The message loop: name, connect, SUBMIT, FETCH, disconnect, Ctrl+C; pulse; statistics |
| `src/layer_pipeline.c/.h` | The 3 layer threads, their mutex and condition variable |

Build: `make` → `build/pkt_server`. Run on the Pi: `./pkt_server` (Ctrl+C to stop).

---

## 🔄 What the server does

![Server flowchart: register the name, create shared memory, wait, then handle connect, disconnect, SUBMIT, FETCH or stop](../docs/images/server.png)

1. **`name_attach("pkt_sanitizer")`**: registers the name so the client can find it.
2. **`stats_create()`**: creates the shared-memory statistics.
3. **`MsgReceive()`** in a loop. What arrives:

| Arrives | Handled by | What happens |
| --- | --- | --- |
| `_IO_CONNECT` (from `name_open`) | `main` | reply `EOK`, clients + 1 |
| `MSG_SUBMIT_FRAMES` | `handle_submit` | check the header and size (≥ 64 KB); `MsgReadv` the frame table and the frames into 2 IOV parts; check every descriptor; **reply at once with a job id**; run the pipeline; update statistics; **`MsgDeliverEvent`** = the completion pulse |
| `MSG_FETCH_RESULT` | `handle_fetch` | check the job id; **`MsgReplyv`** with a 3-part IOV: result header + frame table + sanitized frames; free the job |
| disconnect pulse | `main` | `ConnectDetach`, clients − 1 |
| Ctrl+C / terminate | `handle_stop_signal` | leave the loop, remove the name and the shared memory |

Bad input gets `MsgError` with a reason (`reply_error`), never a crash. One job is kept at a time; a new SUBMIT replaces it.

## 🧵 layer_pipeline.c, the 3 threads

`pipeline_run(job)` starts 3 POSIX threads and waits for them:

| Thread | Function | Checks | Then |
| --- | --- | --- | --- |
| L2 Ethernet | `layer2_thread` | ≥ 14 bytes, EtherType IPv4 | zero 14 bytes |
| L3 IPv4 | `layer3_thread` | waits for L2; version, IHL, checksum, total length | zero 20–60 bytes |
| L4 TCP/UDP | `layer4_thread` | waits for L3; TCP or UDP, header length | zero the header, `payload_sanitize` |

- One **mutex** (`state_lock`) guards the progress counters, the reject bitmask and each frame's status.
- One **condition variable** (`state_changed`): each thread sleeps until the previous layer has passed frame *i*, and `pthread_cond_broadcast` wakes it.
- A rejected frame is **wiped after its headers** (fail closed), and the server prints `rejected -> wiped its other N bytes`.
- For the packet the client asked to see, each thread prints its layer, so the server console shows L2 → L3 → L4 for that packet.

Flowchart and timing of the threads: [docs/01_concepts.md](../docs/01_concepts.md#6--three-threads-one-per-layer-a-pipeline).

## 🖨️ What the console shows

```
[server] registered as "pkt_sanitizer", waiting for clients (Ctrl+C to stop)
[server] statistics published in shared memory "/pkt_sanitizer_stats"
[server] client connected
[server] job 1 received: N frames, ... payload bytes ...
[L2 Ethernet thread] frame No. 7 -> OK ...
[L3 IPv4 thread] frame No. 7 -> OK ...
[L4 TCP/UDP thread] frame No. 7 -> OK ...
[server]   L2 Ethernet thread handled N frames, rejected R   (one line per layer)
[server] job 1: completion pulse sent to client
[server] job 1: results sent to client via IOV
[server] client disconnected
```

---

➡️ **Next:** [pkt_client/README.md](../pkt_client/README.md)

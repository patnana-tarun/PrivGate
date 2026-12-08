# 📊 pkt_monitor/ · Live statistics from shared memory

⬅️ [Main README](../README.md) · 🗂️ Code tour: [common](../common/README.md) → [pkt_server](../pkt_server/README.md) → [pkt_client](../pkt_client/README.md) → **pkt_monitor**

**Why this folder exists:** to show a second QNX communication method. The monitor learns what the server did **without sending it a single message**: it reads the server's shared memory.

| File | What it does |
| --- | --- |
| `src/monitor.c` | Wait until the shared-memory object exists, map it, and print a line whenever the counters change |

Build: `make` → `build/pkt_monitor`. Run on the Pi: `./pkt_monitor` (Ctrl+C to stop).

## 🔄 How it works

1. `stats_open()` → `shm_open("/pkt_sanitizer_stats")` + `mmap`. If the server is not running yet, it waits and tries again.
2. Every 100 ms: `stats_snapshot()` takes the **process-shared mutex**, copies all counters, releases it.
3. If anything changed, it prints a time-stamped line: clients, jobs, frames, rejected per layer (L2/L3/L4), fields masked, last job time.
4. If the server stops or is killed, it prints `server pid … stopped` (or `is gone`) and waits for the next server.

It can be started before or after the server.

## 🎬 Try it

```sh
# window 1          # window 3            # window 2
./pkt_server        ./pkt_monitor         ./pkt_client /tmp/input.pcap 7 3
```
After the client's run, a new line appears in window 3, and the client's last block (`Server statistics, read from shared memory`) shows the same numbers.
To see the object itself: `ls -l /dev/shmem/pkt_sanitizer_stats`.

---

➡️ **Next:** [tests/README.md](../tests/README.md), or back to the [reading order](../README.md#-read-in-this-order-beginners-start-here)

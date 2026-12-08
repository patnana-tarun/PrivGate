# 🔨 03 · Build and test

⬅️ [02 · Laptop setup](02_laptop_setup.md) · 📚 [All docs](README.md)

One `Makefile` builds everything. Momentics uses the same file, so the terminal and the IDE always build the same code.

---

## 🧪 Step 1 · Test the packet logic on the laptop (no QNX, no Pi)

```sh
make host-test
```

It compiles two test programs with the normal Ubuntu `gcc` and runs them:

| Test | What it checks |
| --- | --- |
| `build/test_pipeline tests/sample.pcap 2 3` | The 3 layer threads + sanitizer on `sample.pcap`, with 3 IPv4 checksums broken on purpose. Every header byte must be zero, every rejected frame wiped, every broken frame rejected |
| `build/test_stats` | The shared-memory statistics between **separate processes**: one creates and writes, another reads it back; two processes each add 1 a hundred thousand times under the shared mutex and the total must be exactly 200,000; after delete it can no longer be opened |

✅ The output must end with:
```
[test] frames: 72  rejected: 9  masked fields: 69
[test] ALL CHECKS PASSED
[stats-test] ALL CHECKS PASSED
```
(9 rejected = 6 ARP + 3 broken checksums.)

**Try your own capture:**
```sh
build/test_pipeline my_capture.pcap <packet_no> <fault_count>
```
It writes `/tmp/test_stripped.pcap` and `/tmp/test_masked.pcap` (open them in Wireshark).

**Re-create all example outputs:** `make examples` (see [examples/README.md](../examples/README.md)).

## 🍓 Step 2 · Build for the Raspberry Pi

```sh
source ~/qnx800/qnxsdp-env.sh      # optional: the Makefile finds the SDP by itself
make
file build/pkt_server build/pkt_client build/pkt_monitor
```

`make` runs `qcc -Vgcc_ntoaarch64le` (QNX's compiler, for the Pi's 64-bit ARM CPU) three times:

| Program | Built from |
| --- | --- |
| `build/pkt_server` | `pkt_server/src/server.c`, `layer_pipeline.c`, `common/pkt_layers.c`, `common/pkt_stats.c` |
| `build/pkt_client` | `pkt_client/src/client.c`, `pcap_batch.c`, `common/pkt_layers.c`, `common/pkt_stats.c` |
| `build/pkt_monitor` | `pkt_monitor/src/monitor.c`, `common/pkt_stats.c` |

✅ `file` must say **ELF 64-bit LSB … ARM aarch64** for all three. They do not run on the laptop; that is expected.
After changing code, run `make` again (it rebuilds only what changed). `make clean` deletes `build/`.

## 🖥️ Optional · Build for a QNX x86_64 virtual machine

If you run QNX in VMware instead of on a Pi:
```sh
make BUILD_DIR=build-x86_64 QNX_TARGET_VARIANT=gcc_ntox86_64
```

## 📝 Optional · Edit in Momentics

The folder is already a Momentics project (`.project`, `.cproject`). Import it with **File → Import → General → Existing Projects into Workspace**, and do **not** tick "Copy projects into workspace". Details: [07 · Momentics](07_momentics.md).

---

## ✔️ Check before moving on

- [ ] `make host-test` ends with both `ALL CHECKS PASSED` lines.
- [ ] `make` builds the 3 programs with no errors and no warnings.
- [ ] `file build/pkt_server` says `ARM aarch64`.

---

➡️ **Next:** [04 · Record with Wireshark](04_wireshark_recording.md)

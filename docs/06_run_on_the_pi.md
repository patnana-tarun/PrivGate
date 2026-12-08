# ▶️ 06 · Run it on the Pi (terminal)

⬅️ [05 · Raspberry Pi setup](05_raspberry_pi_setup.md) · 📚 [All docs](README.md)

The **server** starts first and waits. The **client** runs in a second window and prints the result. The **monitor** is optional, in a third window.

---

## 📤 Step 1 · Copy the programs and captures to the Pi

From the repository folder on the laptop (after `make`):
```sh
scp build/pkt_server build/pkt_client build/pkt_monitor \
    $(ls examples/*/*.pcap | grep -v /output_) qnxuser@10.0.0.1:/tmp/
```
Password `qnxuser`. Repeat after every `make`, and after every Pi reboot (**`/tmp` is emptied at boot**).

## 🖧 Step 2 · Start the server (window 1)

```sh
ssh qnxuser@10.0.0.1
cd /tmp && chmod +x pkt_server pkt_client pkt_monitor
./pkt_server
```
It prints:
```
[server] registered as "pkt_sanitizer", waiting for clients (Ctrl+C to stop)
[server] statistics published in shared memory "/pkt_sanitizer_stats"
```
Leave it running. If it says it **may not create public channels**, type `su` (password `root`) and start it again as root.

## 📊 Step 3 · Start the monitor (window 3, optional)

```sh
ssh qnxuser@10.0.0.1
/tmp/pkt_monitor
```
It prints a line each time the server's statistics change. It never sends the server a message: it reads the shared memory. To see the object itself: `ls -l /dev/shmem/pkt_sanitizer_stats`.

## 📨 Step 4 · Run the client (window 2)

```sh
ssh qnxuser@10.0.0.1
/tmp/pkt_client /tmp/input.pcap 7 3
```

### The arguments

| Argument | Meaning | Example |
| --- | --- | --- |
| `<capture>` | The `.pcap` to send. It must be **on the Pi** | `/tmp/input.pcap` |
| `[packet_no]` | Wireshark's **No.** of the packet to print in full (default 1) | `7` |
| `[fault_count]` | Break the IPv4 checksum of this many frames, to show detection (default 0) | `3` |
| `all` (instead of a number) | Break one packet for **each of the 7 reject reasons**, so L2, L3 and L4 all reject something | `/tmp/web_store.pcap 158 all` |

### What it prints, in order

```
[batch] ... frames in batch ...                        <- capture loaded, grown to >= 64 KB
[client] fault injection: IPv4 checksum corrupted in 3 frame(s): ...
[client] connected to "pkt_sanitizer"
[client] sending N frames (... bytes payload) to the server via IOV
[client] server accepted job 1; client is free while it works
[client] waiting for the server's completion pulse ...
[client] pulse received: job 1 done, 3 frame(s) rejected
... packet 7: INPUT bytes, Ethernet / IPv4 / UDP fields, OUTPUT bytes (headers 00) ...
... SUMMARY: one line per packet, then "Rejected packets of the input file" ...
[client] wrote /tmp/output_stripped.pcap ...
[client] wrote /tmp/output_masked.pcap ...
Server statistics, read from shared memory "/pkt_sanitizer_stats" (no message sent): ...
```
Window 1 shows `job 1 received`, what each layer thread did, `completion pulse sent to client` and `results sent to client via IOV`.

Compare the printed Ethernet, IPv4 and UDP fields with Wireshark's Packet Details for the same packet: they must match exactly.

### More runs

| Show | Command |
| --- | --- |
| 🔑 Masking | `/tmp/pkt_client /tmp/sample.pcap 2 0` |
| 🗝️ Every secret type | `/tmp/pkt_client /tmp/secrets.pcap 10 0` |
| 🚫 Every reject reason | `/tmp/pkt_client /tmp/malformed.pcap 12 0` |
| 🌐 A browser login | `/tmp/pkt_client /tmp/web_login.pcap 26 0` |
| 🧪 All 7 reasons in any capture | `/tmp/pkt_client /tmp/web_store.pcap 158 all` |

All captures and their expected numbers: [examples/README.md](../examples/README.md).

## ⏱️ Step 5 · The 10-second timeout

Press **Ctrl+C** in window 1 (server stops). Run the client again in window 2. It prints `server not available yet ... retrying` for 10 seconds, then `ERROR: cannot connect to server`. The monitor reports that the server is gone.

## 📥 Step 6 · Bring the results back to Wireshark

The client writes its two output files **in the same folder as the input capture** (here `/tmp`). On the laptop:
```sh
scp qnxuser@10.0.0.1:/tmp/output_masked.pcap qnxuser@10.0.0.1:/tmp/output_stripped.pcap .
wireshark output_masked.pcap &
```
Open the input next to it; packet No. N is the same packet in both. See [04 · Record with Wireshark](04_wireshark_recording.md#-send-it-through-the-project-and-compare).

## 🖥️ No laptop? Run on the Pi alone (monitor + keyboard)

Log in as `qnxuser`, then split the screen with `screen`:
1. `screen`, press Enter, then `/tmp/pkt_server` (top window).
2. **Ctrl+A** then **S** (capital) splits the screen. **Ctrl+A**, **Tab** moves to the bottom. **Ctrl+A**, **c** opens a shell there.
3. `/tmp/pkt_client /tmp/input.pcap 7 3` in the bottom window.
4. Scroll back: **Ctrl+A**, **Esc**, arrow keys; **Esc** to stop. Leave: `exit` in each window.

---

➡️ **Next:** [07 · Momentics](07_momentics.md) to do the same from the IDE, or the [code tour](../common/README.md)

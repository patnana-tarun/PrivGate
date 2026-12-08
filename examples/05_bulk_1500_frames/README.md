# 📦 05 · Bulk: 1,500 frames in one message

⬅️ [All examples](../README.md)

**In one line:** a large mixed capture that is already over 64 KB, so it goes to the server as one message with no repeats; 3 secrets are hidden inside.

## 🤔 Why this example exists

To show the design handles volume: 1,500 frames (about 460 KB) travel in **one** 3-part IOV message, and the 3 threads process them as a pipeline. Finding 3 secrets among 1,500 frames shows the sanitizer checks every packet.

## 📂 Files

| File | What it is |
| --- | --- |
| `bulk.pcap` | 1,500 made-up frames of mixed traffic, some ARP, 3 hidden secrets |
| `output_masked.pcap` | 1,500 frames, 3 fields masked |
| `output_stripped.pcap` | 1,500 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 251 |

## ▶️ Run it

```sh
build/test_pipeline examples/05_bulk_1500_frames/bulk.pcap 251 0  # laptop
./pkt_client /tmp/bulk.pcap 251 0                                   # on the Pi
```

## 🔍 What to look at (packet 251)

| | Payload |
| --- | --- |
| 📥 Input | `username=frank&password=Bulk-Secret-1` |
| 📤 Output | `username=frank&password=*************` |

The log says `replayed 0 extra full pass(es)` and `frame bytes 470847`: no repeats were needed.

## ✅ Expected result

```
[test] frames: 1500  rejected: 22  masked fields: 3
```
22 rejected = the ARP packets (L2).

---

➡️ **Next:** [06_real_loopback_curl](../06_real_loopback_curl/README.md)

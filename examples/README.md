# 🧪 Examples: captures and their results

⬅️ [Back to the main README](../README.md)

Each folder holds **one input capture and what the project made of it**. You can open everything in Wireshark without building anything.

| File in each folder | What it is |
| --- | --- |
| 📥 `<name>.pcap` | The input capture (all data in it is fake) |
| 🎭 `output_masked.pcap` | Original headers put back, **secrets masked**. Open it next to the input |
| 🕳️ `output_stripped.pcap` | Headers **zeroed**, exactly as the server returns them. Wireshark cannot decode it, which is the point |
| 📝 `laptop_run.txt` | The console log: the chosen packet's 3 layers, and the totals |
| 📖 `README.md` | Why this example exists, how to run it, what to look for |

## 📋 The 10 examples

| # | Folder | Shows | Run with | Frames · rejected · masked |
| --- | --- | --- | --- | --- |
| 1 | [01_real_capture_dns](01_real_capture_dns/) | 🌍 A real lab capture: header stripping + 3 broken checksums | `input.pcap 7 3` | 662 · 3 · 0 |
| 2 | [02_first_login_sample](02_first_login_sample/) | 🔑 The smallest login example | `sample.pcap 2 0` | 72 · 6 · 72 |
| 3 | [03_every_kind_of_secret](03_every_kind_of_secret/) | 🗝️ Every secret type the sanitizer knows | `secrets.pcap 10 0` | 413 · 0 · 549 |
| 4 | [04_broken_packets](04_broken_packets/) | 🚫 One bad packet for each of the 7 reject reasons | `malformed.pcap 12 0` | 1115 · 533 · 0 |
| 5 | [05_bulk_1500_frames](05_bulk_1500_frames/) | 📦 1,500 frames in one message, 3 secrets hidden inside | `bulk.pcap 251 0` | 1500 · 22 · 3 |
| 6 | [06_real_loopback_curl](06_real_loopback_curl/) | 💻 Real traffic recorded with `curl` on a laptop | `real_loopback.pcap 4 0` | 662 · 0 · 128 |
| 7 | [07_web_login](07_web_login/) | 🌐 A browser login on the demo site | `web_login.pcap 26 0` | 348 · 0 · 51 |
| 8 | [08_demo_shop_11_cases](08_demo_shop_11_cases/) | 🛍️ All 11 test cases of `demo_web/` | `web_demo.pcap 52 0` | 409 · 0 · 81 |
| 9 | [09_store_visit](09_store_visit/) | 🛒 A whole visit to the realistic store `demo_store/` | `web_store.pcap 158 0` | 478 · 0 · 76 |
| 10 | [10_store_edge_cases](10_store_edge_cases/) | 🧩 13 tricky edge cases, including 2 known limits | `web_store_edges.pcap 49 0` | 304 · 0 · 92 |

**"Run with"** = the client's arguments: `<capture> <packet No. to show in full> <IPv4 checksums to break>`.
**Frames** is larger than the packet count when the capture is under 64 KB: the client repeats it until the batch is big enough.

🧭 **New here?** Go in this order: **1** (headers) → **2** (masking) → **4** (rejects) → **7** (a browser login) → the rest.

## 🔍 How to compare input and output in Wireshark

1. Open both files in **two Wireshark windows**:
   ```sh
   wireshark examples/07_web_login/web_login.pcap &
   wireshark examples/07_web_login/output_masked.pcap &
   ```
2. In both, press **Ctrl+G** (Go to packet) and type the packet number from the table, for example `26`.
3. In **Packet Details**, right-click → **Expand Subtrees**. For web captures, open **HTML Form URL Encoded**.
4. The input shows `password: Secret123`; the output shows `password: *********`.
5. Open `output_stripped.pcap` too: Wireshark shows the packets as unknown data, because every header byte is `00`.

💡 Wireshark marks the TCP checksums in the output as wrong. That is expected: the payload changed and the checksums are not recalculated.

## 🔁 Re-create the outputs yourself

```sh
make examples          # or: sh examples/make_outputs.sh
```

It builds `build/test_pipeline` (the laptop build of the server's 3 layer threads and sanitizer) and runs it on every folder.
This is the **same packet code** that runs on the Pi. We checked it against a real Pi run: the laptop output and the Pi's `output_masked.pcap` / `output_stripped.pcap` were **byte for byte identical**.

On the Pi the same result comes from `pkt_client` (see [docs/06_run_on_the_pi.md](../docs/06_run_on_the_pi.md)):
```sh
scp $(ls examples/*/*.pcap | grep -v /output_) qnxuser@10.0.0.1:/tmp/   # the 10 inputs only
./pkt_client /tmp/web_login.pcap 26 0                                    # on the Pi: writes /tmp/output_*.pcap
```
⚠️ All example outputs share the names `output_masked.pcap` / `output_stripped.pcap`, so in one folder on the Pi each run overwrites the last one.

## 📌 Where the inputs come from

The inputs are copies of `tests/sample.pcap` and `tests/datasets/*.pcap` (see [tests/README.md](../tests/README.md) for the scripts that generate or record them), plus one real capture from the setup guide.

---

➡️ **Next:** [01_real_capture_dns](01_real_capture_dns/README.md), then [docs/02_laptop_setup.md](../docs/02_laptop_setup.md) when you want to build it yourself.

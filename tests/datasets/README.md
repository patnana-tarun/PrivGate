# tests/datasets/: The demo captures

[tests/](../README.md) | [examples/](../../examples/README.md)

**Why this folder exists:** these are the original captures that the scripts write and record. [`examples/`](../../examples/README.md) holds a copy of each **next to its results**, which is where to look first.

All data is **fake**: `example.com` / `example.org` addresses, test card numbers, passwords like `Secret123`.

| File | Made by | What it is | Example folder |
| --- | --- | --- | --- |
| `secrets.pcap` | `gen_datasets.py` | Every kind of secret + clean packets | [03](../../examples/03_every_kind_of_secret/) |
| `malformed.pcap` | `gen_datasets.py` | One bad frame per reject reason | [04](../../examples/04_broken_packets/) |
| `bulk.pcap` | `gen_datasets.py` | 1,500 frames, 3 hidden secrets | [05](../../examples/05_bulk_1500_frames/) |
| `real_loopback.pcap` | `capture_loopback.sh` (recorded) | `curl` against a local server | [06](../../examples/06_real_loopback_curl/) |
| `web_login.pcap` | browser on `demo_web/` (recorded) | A login on the demo site | [07](../../examples/07_web_login/) |
| `web_demo.pcap` | `demo_web/simulate_browser.py` (recorded) | All 11 demo-shop cases | [08](../../examples/08_demo_shop_11_cases/) |
| `web_store.pcap` | `demo_store/simulate_visit.py` (recorded) | A full store visit | [09](../../examples/09_store_visit/) |
| `can_bench.pcap` + `.jsonl` | `gen_can_datasets.py` | CAN bus (link type 227), 60 rounds, 462 frames: GNSS 0x3E8, driver card 0x5A0, OBD-II / UDS VIN (classic, CAN FD, 29-bit), UDS seed/key, J1939 position, VIN and driver id; 231 canaries, decoys | none (`make host-test-can`) |
| `can_bench.slcan` | `gen_can_datasets.py` | The same bus as slcan text lines (classic frames), for `privgw --can-tx` and the pseudo-terminal test | none |
| `can_edge.pcap` + `.jsonl` | `gen_can_datasets.py` | 35 CAN edge cases: lost, out-of-order and late ISO-TP frames, CAN FD single frame, 29-bit UDS, J1939 RTS/CTS, UDS write VIN, 5 malformed records, error and remote frames | none |
| `web_store_edges.pcap` | `demo_store/simulate_visit.py --edge-cases` (recorded) | 13 edge cases | [10](../../examples/10_store_edge_cases/) |

Copy them all to the Pi: `scp tests/sample.pcap tests/datasets/*.pcap qnxuser@10.0.0.1:/tmp/`

---

**Next:** [demo_web/README.md](../../demo_web/README.md)

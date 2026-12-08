# 🌍 01 · Real lab capture: header stripping + broken checksums

⬅️ [All examples](../README.md)

**In one line:** a real capture from a laptop. The server strips every header, and catches 3 packets whose IPv4 checksum the client broke on purpose.

## 🤔 Why this example exists

This is the main demo of the project setup guide. It shows the two basic jobs:
1. **Header stripping**: packet 7 is a DNS query. Its 42 header bytes (14 Ethernet + 20 IPv4 + 8 UDP) become `00`.
2. **Validation**: the third argument `3` breaks the IPv4 checksum of 3 frames. The L3 thread notices and rejects them.

There is nothing to mask here: the rest of the traffic is HTTPS (encrypted), and DNS carries no passwords. Example 02 shows masking.

## 📂 Files

| File | What it is |
| --- | --- |
| `input.pcap` | 105 real packets (59 TCP, 46 UDP, all IPv4): DNS look-ups and HTTPS connection set-ups |
| `output_masked.pcap` | 662 frames, headers restored, nothing masked, 3 frames wiped (the rejected ones) |
| `output_stripped.pcap` | 662 frames, every header zeroed |
| `laptop_run.txt` | The 3 layers of packet 7 as the threads printed them |

## ▶️ Run it

```sh
build/test_pipeline examples/01_real_capture_dns/input.pcap 7 3     # laptop (after make host-test)
./pkt_client /tmp/input.pcap 7 3                                     # on the Pi
```

## 🔍 What to look at

- **Wireshark, `input.pcap`, packet 7** (Ctrl+G → `7`): *Domain Name System (query)* for `crl3.digicert.com`, from `10.158.248.150` port 62216 to the DNS server `10.158.248.9` port 53.
- **`laptop_run.txt`**: the same fields as Wireshark (MAC addresses, TTL 128, checksum `0x4ac4 [correct]`, ports). Put them side by side; every field matches.
- **`output_stripped.pcap`, packet 7**: the first 42 bytes are `00`, the DNS question is still there.
- **Why 662 frames?** The 105 packets are only about 11 KB. The project requires at least 64 KB per message, so the client repeats the capture (5 extra passes) until it reaches 65,547 bytes.

## ✅ Expected result

```
[test] frames: 662  rejected: 3  masked fields: 0
[test] rejected by layer  L2:0  L3:3  L4:0
```
On the Pi the client lists the 3 rejected frames as `bad IP checksum`.

---

➡️ **Next:** [02_first_login_sample](../02_first_login_sample/README.md), where something gets masked.

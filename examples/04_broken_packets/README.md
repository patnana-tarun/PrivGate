# 🚫 04 · Broken packets: every reject reason

⬅️ [All examples](../README.md)

**In one line:** every second packet is broken in a different way; each layer thread rejects the ones it cannot read safely.

## 🤔 Why this example exists

A sanitizer must not trust its input. This capture holds **one bad frame for each of the 7 reject reasons**, each followed by a good frame, so you can see which layer catches what.

## 📂 Files

| File | What it is |
| --- | --- |
| `malformed.pcap` | 23 packets: odd numbers are good UDP frames, even numbers are broken |
| `output_masked.pcap` | 1,115 frames. Rejected frames keep only their headers; the rest is wiped to `00` |
| `output_stripped.pcap` | 1,115 frames, headers zeroed |
| `laptop_run.txt` | Packet 12 stopping at the L3 thread |

## 📋 Packet by packet

| No. | Broken how | Rejected at | Reason printed |
| --- | --- | --- | --- |
| 2 | Only 12 bytes long | L2 | `too short` |
| 4 | ARP request | L2 | `not IPv4` |
| 6 | IPv6 packet | L2 | `not IPv4` |
| 8 | 802.1Q VLAN tag | L2 | `not IPv4` |
| 10 | IP version field = 6 | L3 | `bad IP header` |
| 12 | IPv4 header checksum wrong | L3 | `bad IP checksum` |
| 14 | IP total length 400, frame much shorter | L3 | `bad IP length` |
| 16 | ICMP (ping) | L4 | `L4 not TCP/UDP` |
| 18 | IP fragment (no TCP/UDP header) | L4 | `L4 not TCP/UDP` |
| 20 | TCP data offset 12 bytes (minimum 20) | L4 | `bad L4 header` |
| 22 | UDP length 200, packet shorter | L4 | `bad L4 header` |

## ▶️ Run it

```sh
build/test_pipeline examples/04_broken_packets/malformed.pcap 12 0  # laptop
./pkt_client /tmp/malformed.pcap 12 0                                 # on the Pi
```
Use fault count `0`: the file is already broken. Show packet **12** (stops at L3) or **16** (stops at L4).

## 🔍 What to look at

- **`laptop_run.txt`**: L2 says OK, L3 says `frame No. 12 -> bad IP checksum`, and the L4 thread prints `frame No. 12 rejected -> wiped its other 43 bytes (nothing unchecked leaves the server)`.
- **`output_masked.pcap`, packet 12**: the 14-byte Ethernet header is back, everything after it is `00`. The payload text `checksum broken` is gone. This is **fail closed**: data that was never checked for secrets is never returned.
- On the Pi, the client prints `Rejected packets of the input file` with each No. and its reason.

## ✅ Expected result

```
[test] frames: 1115  rejected: 533  masked fields: 0
```
L2 rejects 196, L3 145, L4 192 (all 7 reasons appear).

---

➡️ **Next:** [05_bulk_1500_frames](../05_bulk_1500_frames/README.md)

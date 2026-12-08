# 🔑 02 · The smallest login example

⬅️ [All examples](../README.md)

**In one line:** 12 made-up packets; packet 2 is a login form whose password the server masks.

## 🤔 Why this example exists

It is the test capture behind `make host-test`, and the quickest way to see masking. It is small enough to read every packet in Wireshark.

## 📂 Files

| File | What it is |
| --- | --- |
| `sample.pcap` | 12 packets: 1 ARP, an HTTP `POST /login`, replies with `Set-Cookie`, a `GET` with `Authorization` and `Cookie`, a syslog line with an e-mail and a card number, a DNS query |
| `output_masked.pcap` | 72 frames (repeated to reach 64 KB), secrets masked |
| `output_stripped.pcap` | 72 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 2 |

## ▶️ Run it

```sh
build/test_pipeline examples/02_first_login_sample/sample.pcap 2 0  # laptop
./pkt_client /tmp/sample.pcap 2 0                                     # on the Pi
```

## 🔍 What to look at

| | Packet 2 payload |
| --- | --- |
| 📥 Input | `username=alice&password=Secret123` |
| 📤 Output | `username=alice&password=*********` |

The user name stays; only the password value is replaced, with the same number of characters.
The ARP packet is rejected at L2 (`not IPv4`): ARP has no IPv4 header to strip.

## ✅ Expected result

```
[test] frames: 72  rejected: 6  masked fields: 72
```
6 rejected = the 1 ARP packet × 6 passes. 72 masked = 12 fields × 6 passes.

---

➡️ **Next:** [03_every_kind_of_secret](../03_every_kind_of_secret/README.md)

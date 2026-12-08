# 🌐 07 · A browser login on the demo site

⬅️ [All examples](../README.md)

**In one line:** a real browser signs in on the local demo site; Wireshark sees the e-mail and password in clear text; the server masks them.

## 🤔 Why this example exists

It is the backup for the **live demo**: "over plain HTTP anyone on the path can read a login". If the live capture fails in front of an audience, this file shows the same thing.

## 📂 Files

| File | What it is |
| --- | --- |
| `web_login.pcap` | 34 real packets: the browser loads the page and posts the login form |
| `output_masked.pcap` | 348 frames (repeated to 64 KB), 51 fields masked |
| `output_stripped.pcap` | 348 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 26 |

## 🎬 How to record your own

Follow [docs/04_wireshark_recording.md](../../docs/04_wireshark_recording.md), method B, with `python3 demo_web/server.py` and the **C1 Sign in** card.

## ▶️ Run it

```sh
build/test_pipeline examples/07_web_login/web_login.pcap 26 0  # laptop
./pkt_client /tmp/web_login.pcap 26 0                            # on the Pi
```

## 🔍 What to look at (packet 26)

| | Payload |
| --- | --- |
| 📥 Input | `email=alice%40example.com&password=Secret123` |
| 📤 Output | `email=*****%40example.com&password=*********` |

`%40` is how a browser writes `@` inside a form. The sanitizer understands both.
In Wireshark, open **HTML Form URL Encoded** in Packet Details, or right-click → **Follow → HTTP Stream**.
The session cookie in the server's reply (`Set-Cookie`) is masked as well.

## ✅ Expected result

```
[test] frames: 348  rejected: 0  masked fields: 51
```

---

➡️ **Next:** [08_demo_shop_11_cases](../08_demo_shop_11_cases/README.md)

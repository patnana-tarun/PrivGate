# 🛍️ 08 · The demo shop: 11 cases

⬅️ [All examples](../README.md)

**In one line:** a recording of all 11 numbered cases of `demo_web/`, one per sanitizer feature.

## 🤔 Why this example exists

Each case's URL starts with its number (`/c1/…` to `/c11/…`), so you can jump to any feature with one Wireshark filter. It is the complete backup for a feature-by-feature demo.

## 📂 Files

| File | What it is |
| --- | --- |
| `web_demo.pcap` | 314 real packets, recorded by `demo_web/simulate_browser.py` |
| `output_masked.pcap` | 409 frames, 81 fields masked |
| `output_stripped.pcap` | 409 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 52 (C1 login) |

## 📋 Case → packet

| Case | What it shows | Wireshark display filter | Packet No. |
| --- | --- | --- | --- |
| C1 | Login form: password + e-mail (`%40`), sets a cookie | `http.request.uri == "/c1/login"` | 52 |
| C2 | Account page: `Cookie` header, e-mail in the reply | `http.cookie` | 64 |
| C3 | Password in a URL (`pwd=`) | `http.request.uri contains "pwd="` | 76 |
| C4 | Change password (`passwd=`, `pass=`) | `http.request.uri == "/c4/change-password"` | 90 |
| C5 | Checkout: card with spaces (sent as `+`), e-mail | `http.request.uri == "/c5/checkout"` | 104 |
| C6 | Card formats: dashes, 16 digits, 15-digit Amex | `http.request.uri contains "/c6/"` | 118, 132, 146 |
| C7 | Basic auth (`Authorization: Basic`) | `http.authorization` | 170 |
| C8 | API token (`Authorization: Bearer`) | `http.authorization contains "Bearer"` | 182 |
| C9 | E-mail + card inside free text, phone kept | `http.request.uri == "/c9/contact"` | 196 |
| C10 | 7 edge cases (capitals, 3 in 1, not-secrets, card lengths…) | `http.request.uri contains "/c10/"` | 210 to 294, every 14 |
| C11 | Clean page: nothing masked | `http.request.uri == "/c11/catalog"` | 306 |

## ▶️ Run it

```sh
build/test_pipeline examples/08_demo_shop_11_cases/web_demo.pcap 52 0  # laptop
./pkt_client /tmp/web_demo.pcap 52 0                                     # on the Pi
```
Change `52` to any packet No. from the table to show that case in full.

## 🔍 What to look at (packet 52)

| | Payload |
| --- | --- |
| 📥 Input | `email=alice%40example.com&password=Secret123` |
| 📤 Output | `email=*****%40example.com&password=*********` |

## ✅ Expected result

```
[test] frames: 409  rejected: 0  masked fields: 81
```

---

➡️ **Next:** [09_store_visit](../09_store_visit/README.md)

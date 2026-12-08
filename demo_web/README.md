# 🌐 demo_web/ · The "demo shop" (11 test cases)

⬅️ [Main README](../README.md)

**Why this folder exists:** to create readable secrets on your own laptop, in front of an audience, and catch them with Wireshark. One case per sanitizer feature, so you can show each rule on its own.

| File | What it is |
| --- | --- |
| `server.py` | A small plain-HTTP web server (Python standard library only, no internet) |
| `index.html`, `style.css`, `app.js` | The page with 11 numbered cards |
| `simulate_browser.py` | Clicks through all 11 cases like a browser (used to record `web_demo.pcap`) |

## ▶️ Start it

```sh
python3 demo_web/server.py              # open http://127.0.0.1:8080/
python3 demo_web/server.py --port 8081  # if 8080 is taken
```
For every request the terminal prints the case and what the QNX server should mask. Every URL starts with its case number (`/c1/…` to `/c11/…`), so Wireshark's Info column shows the case.

## 📋 The 11 cases

| Case | Shows | Wireshark display filter |
| --- | --- | --- |
| C1 | Login form: password + e-mail (`%40`), sets a cookie | `http.request.uri == "/c1/login"` |
| C2 | Account page: `Cookie` header, e-mail in the reply | `http.cookie` |
| C3 | Password in a URL (`pwd=`) | `http.request.uri contains "pwd="` |
| C4 | Change password (`passwd=`, `pass=`) | `http.request.uri == "/c4/change-password"` |
| C5 | Checkout: card with spaces (sent as `+`), e-mail | `http.request.uri == "/c5/checkout"` |
| C6 | Card formats: dashes, 16 digits, 15-digit Amex | `http.request.uri contains "/c6/"` |
| C7 | Basic auth | `http.authorization` |
| C8 | API token (Bearer) | `http.authorization contains "Bearer"` |
| C9 | E-mail + card in free text, phone kept | `http.request.uri == "/c9/contact"` |
| C10 | 7 edge cases | `http.request.uri contains "/c10/"` |
| C11 | Clean page: nothing masked | `http.request.uri == "/c11/catalog"` |

## 🎬 Live demo in 8 steps

1. `python3 demo_web/server.py` (leave it running).
2. Wireshark → **Capture → Options** → **Loopback: lo**, capture filter `tcp port 8080` → **Start**.
3. Browser: `http://127.0.0.1:8080/` → card **C1** → **Sign in** (pre-filled `alice@example.com` / `Secret123`).
4. Wireshark: **Stop**, filter `http.request.uri == "/c1/login"`, click `POST /c1/login`, note its **No.**, open **HTML Form URL Encoded**.
5. **File → Save As** → type **pcap** → `web_login_live.pcap`.
6. `scp web_login_live.pcap qnxuser@10.0.0.1:/tmp/`
7. On the Pi: `./pkt_client /tmp/web_login_live.pcap <No.> 0` → `password=Secret123` becomes `password=*********`.
8. Copy `/tmp/output_masked.pcap` back, open it next to the input: same packet, now masked.

Backup if anything fails live: [examples/08_demo_shop_11_cases](../examples/08_demo_shop_11_cases/) (`/tmp/web_demo.pcap 52 0`).
More detail on recording: [docs/04_wireshark_recording.md](../docs/04_wireshark_recording.md).

## 🎙️ Re-record the backup

```sh
python3 demo_web/server.py &
dumpcap -i lo -P -s 1514 -f "tcp port 8080" -w tests/datasets/web_demo.pcap &
python3 demo_web/simulate_browser.py
kill %2 %1                               # stop dumpcap, then the server
```

---

➡️ **Next:** [demo_store/README.md](../demo_store/README.md)

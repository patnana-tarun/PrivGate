# demo_store/: "Circuit Bazaar", a realistic fake store

[Main README](../README.md)

**Why this folder exists:** the demo shop (`demo_web/`) is a test page. This one looks like a real online store, so secrets appear where they would in real life, mixed with normal data that must **not** be masked.

| File | What it is |
| --- | --- |
| `server.py` | The store (Python standard library only), port **8081** |
| `static/style.css`, `static/app.js` | Its look and small scripts |
| `simulate_visit.py` | Replays one full customer visit (or, with `--edge-cases`, the 13 edge-case buttons) |

## ▶ Start it

```sh
python3 demo_store/server.py              # open http://127.0.0.1:8081/
python3 demo_store/server.py --port 8082  # if 8081 is taken
```
It can run next to `demo_web/` (port 8080). For every request the terminal prints the case (`C1`–`C11`, same numbers as `demo_web/`) and `QNX should mask: …`.

Demo logins (all fake):

| Where | Login |
| --- | --- |
| Shop sign-in | `alice@example.com` / `Secret123` |
| Staff portal (the browser's own password box) | `admin` / `Admin@123` |

## What is on the site

Cookie banner, search, cart, sign in with "Keep me signed in", create account, forgot password, account page, change password, saved cards, checkout with CVV, support form, order tracking, a **Developers** page (API with a Bearer token, a legacy login link, and the **Sanitizer edge cases** section) and a staff portal with Basic auth.
Which action sends which secret, and its packet number in the backup capture: [examples/09_store_visit](../examples/09_store_visit/README.md). Edge cases: [examples/10_store_edge_cases](../examples/10_store_edge_cases/README.md).

## Capture it

Wireshark → **Loopback: lo**, capture filter `tcp port 8081` → Start → use the site → Stop → **Save As pcap**. Then follow [docs/batch/04_wireshark_recording.md](../docs/batch/04_wireshark_recording.md), method B, from step 4.

Packet numbers in your own capture will differ from the tables: read the **No.** of the request in Wireshark. A form's data is in the packet Wireshark shows as `POST /… (application/x-www-form-urlencoded)`.

## Re-record the backups

```sh
python3 demo_store/server.py &
dumpcap -i lo -P -s 1514 -f "tcp port 8081" -w tests/datasets/web_store.pcap &
python3 demo_store/simulate_visit.py             # or: --edge-cases  (-> web_store_edges.pcap)
kill %2 %1
```

---

**Next:** back to the [reading order](../docs/batch/BATCH_MODE.md#read-in-this-order-beginners-start-here)

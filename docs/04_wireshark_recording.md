# 🦈 04 · Record your own capture with Wireshark

⬅️ [03 · Build and test](03_build_and_test.md) · 📚 [All docs](README.md)

The client reads **classic `.pcap` files with Ethernet headers**. This page shows how to make one that works the first time, and how to find the packet you want to show.

---

## 📏 The 6 rules (or the client refuses the file, or masks nothing)

| # | Rule | Why |
| --- | --- | --- |
| 1 | 💾 Save as **pcap**, not pcapng | The loader reads only the classic pcap format. Wireshark's default is pcapng |
| 2 | 🔌 Record **one interface**, never **any** | "any" records *Linux cooked capture* frames, which have no Ethernet header to strip |
| 3 | ✂️ Limit frames to **1514 bytes** (snaplen) | Loopback and network-card offloading can record huge frames. The client keeps only the first 9,216 bytes of a frame |
| 4 | 🌐 Use **plain HTTP**, not HTTPS | HTTPS payload is encrypted, so there is nothing readable to mask |
| 5 | 🙈 Use **fake** logins only | A capture keeps everything you typed, forever |
| 6 | 📦 Keep it under about **2,000 packets** | One batch holds at most 2,048 frames / 1 MB; extra packets are left out. Under 64 KB is fine: the client repeats it |

Good interfaces on a laptop: `lo` (loopback, for the local demo sites), your Wi-Fi (`wlp…`), the cable to the Pi (`enp…`).

---

## 🅰️ Method A · Automatic (one command, recommended first)

```sh
sh tests/capture_loopback.sh my_capture.pcap
```

It starts a tiny web server on `127.0.0.1:8080`, records `lo` with `dumpcap` (pcap, snaplen 1514), and sends a login form, Basic auth, a cookie, a password in a URL, a Bearer token and a UDP syslog line with an e-mail and a card number. Then it stops.
Needs `python3`, `curl`, `nc` and the `wireshark` group (no `sudo`). Result: like [examples/06_real_loopback_curl](../examples/06_real_loopback_curl/).

---

## 🅱️ Method B · By hand, with a browser (the live demo)

### 1. Start a demo website (terminal 1)
```sh
python3 demo_web/server.py          # http://127.0.0.1:8080  (11 numbered cases)
# or
python3 demo_store/server.py        # http://127.0.0.1:8081  (realistic store)
```
Leave it running. It prints every request and what the server *should* mask.

### 2. Set up the capture in Wireshark
1. Open Wireshark. Choose **Capture → Options…**
2. In the **Input** tab, tick **Loopback: lo** only. Set its **Snaplen (B)** column to `1514`.
3. In the **capture filter** box at the bottom, type `tcp port 8080` (or `8081` for the store).
4. In the **Output** tab, set the format to **pcap** (if you save to a file here).
5. Click **Start**. The packet list starts filling.

💡 Traffic to `127.0.0.1` never leaves the laptop, so **Loopback: lo** is the right interface. Wi-Fi would show nothing.

### 3. Do something with fake data (browser)
Open `http://127.0.0.1:8080/` and click **Sign in** in card **C1** (it is pre-filled with `alice@example.com` / `Secret123`).
The browser may say "Not secure". That is the point of the demo.

### 4. Stop and find the packet
1. Click the red **Stop** ■ button.
2. Type a **display filter** in the bar above the list and press Enter:

   | To find | Display filter |
   | --- | --- |
   | All web requests | `http.request` |
   | Form posts (logins, checkouts) | `http.request.method == "POST"` |
   | The demo login | `http.request.uri == "/c1/login"` |
   | Cookies | `http.cookie` |
   | Basic / Bearer auth | `http.authorization` |
   | DNS | `dns` |
   | Everything the client can use | `ip && (tcp || udp)` |
3. Click the packet `POST /c1/login`. Write down its **No.** (first column), for example `26`. You pass this number to the client.
4. In **Packet Details**, right-click → **Expand Subtrees**. Open **HTML Form URL Encoded**: it shows `email` and `password` in clear text.
5. Optional: right-click → **Follow → HTTP Stream** shows the whole login as text.

### 5. Save as pcap
1. **File → Save As…** saves every packet, whatever the display filter shows.
2. In the Save As window, set **Save as type** to **Wireshark/tcpdump/… - pcap** (not pcapng), name it `web_login_live.pcap`.
3. Prefer only some packets? **File → Export Specified Packets…** → *All packets* + *Displayed* → type **pcap**. Packet numbers then change: open the new file and read the No. again.

### 6. Check the file
```sh
capinfos web_login_live.pcap       # "File type: Wireshark/tcpdump/... - pcap", encapsulation "Ethernet"
```
If it says `pcapng` or `Linux cooked`, see rules 1 and 2.

---

## 🅲 Method C · Real Ethernet between laptop and Pi

With the cable plugged in (laptop `10.0.0.2`, Pi `10.0.0.1`):
```sh
dumpcap -i enp12s0 -P -s 1514 -w pi_link.pcap -a duration:20 &
ping -c 3 10.0.0.1                                                    # ICMP -> rejected at L4
echo "user=alice password=Secret123 mail carol@example.com" | nc -u -w1 10.0.0.1 9999
echo "card 4111-1111-1111-1111" | nc -u -w1 10.0.0.1 9999
wait
```
Replace `enp12s0` with your wired interface (`ip -br link`). `-P` = pcap format, `-s 1514` = snaplen.
You get real MAC addresses, ARP (rejected at L2) and ICMP (rejected at L4). The UDP lines are masked even if nothing listens on port 9999.

---

## 📸 Screenshots for a report or demo (the "expected output")

For the packet you will show:
1. **Packet Details** fully expanded (Ethernet II, Internet Protocol Version 4, TCP/UDP).
2. **Packet Bytes** (the hex pane).
3. Optional **packet diagram**: **Edit → Preferences → Appearance → Layout**, set one pane to **Packet Diagram**.
4. Optional exact text: **File → Export Packet Dissections → As Plain Text**, *Selected packet only*, *All expanded*.

Later, put the client's console output next to these: every Ethernet, IPv4 and TCP/UDP field must match.

## 🔁 Send it through the project and compare

```sh
scp web_login_live.pcap qnxuser@10.0.0.1:/tmp/
ssh qnxuser@10.0.0.1 /tmp/pkt_client /tmp/web_login_live.pcap 26 0   # server must be running
scp qnxuser@10.0.0.1:/tmp/output_masked.pcap .
wireshark output_masked.pcap &
```
No Pi yet? `build/test_pipeline web_login_live.pcap 26 0` gives the same files in `/tmp/test_masked.pcap` and `/tmp/test_stripped.pcap`.
Same packet No., same **HTML Form URL Encoded** view: now `email: *****@example.com`, `password: *********`.

---

➡️ **Next:** [05 · Raspberry Pi setup](05_raspberry_pi_setup.md)

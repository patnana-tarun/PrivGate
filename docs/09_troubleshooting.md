# 🧯 09 · Troubleshooting

⬅️ [08 · Demo script](08_demo_script.md) · 📚 [All docs](README.md)

Every problem we met while building this project, and the fix. Use **Ctrl+F**.

## 🛠️ Laptop and installation

| What you see | Fix |
| --- | --- |
| Software Center download asks for a **serial number** | The licence is not deployed yet. Deploy it in the myQNX License Manager and wait up to 1 hour |
| `qcc: command not found` / `make: qcc: No such file or directory` | Run `source ~/qnx800/qnxsdp-env.sh`, or `make QNX_BASE=/path/to/your/sdp` |
| Build: licence error | Open Momentics or Software Center once and check that the licence is active |
| Momentics or Software Center icon missing | Start them directly: `~/qnx/qnxsoftwarecenter/qnxsoftwarecenter`, `~/qnx/qnxmomenticside/qde` |
| Disk full while unpacking the Pi image | The image needs about 12.5 GB; afterwards delete the `.tar.gz.*` parts |

## 🦈 Wireshark and captures

| What you see | Fix |
| --- | --- |
| Wireshark lists no interfaces / cannot capture | `sudo usermod -aG wireshark $USER`, then log out and back in. (Opening saved files works without this) |
| Save type only shows pcapng | Use **File → Save As** or **Export Specified Packets** and pick **Wireshark/tcpdump/… - pcap** |
| Client: the file is **pcapng** | Save it again as pcap ([04](04_wireshark_recording.md), rule 1) |
| Client: "any interface" / not Ethernet / Linux cooked | Record on one interface (`lo`, Wi-Fi or Ethernet), not "any" |
| Nothing gets masked | The traffic is HTTPS (encrypted), or the secret is in a form the sanitizer does not know (JSON, FTP) |
| `[batch] N frame(s) larger than 9216 bytes` | Not an error: those frames are cut to 9,216 bytes. Set snaplen 1514 to avoid it |
| Wireshark marks TCP checksums as wrong in `output_masked.pcap` | Expected: the payload changed and the checksums are not recalculated |

## 🍓 Raspberry Pi and network

| What you see | Fix |
| --- | --- |
| Files app shows extra SD-card partitions it cannot open | Ignore them; they are QNX partitions. **Never format them** |
| No red LED on the Pi | Check the power supply (5.1 V / 3 A) |
| Pi does not boot (rainbow screen, boot error) | Re-flash the card; try another good-brand card (16 GB or more) |
| `ping 10.0.0.1` times out | Check the cable; wait 60 s; laptop must show `10.0.0.2/24` (`ip -4 -br addr`); on the Pi `ifconfig genet0` ([05](05_raspberry_pi_setup.md), step 6) |
| ssh: "no matching MAC" | `ssh -m hmac-sha2-256 qnxuser@10.0.0.1` |
| ssh: **REMOTE HOST IDENTIFICATION HAS CHANGED** (after re-flashing) | `ssh-keygen -R 10.0.0.1`, then ssh again |
| Pi clock shows 1970 | Normal: no internet and no clock battery. Results are not affected |
| Momentics target "connection refused" | `qconn` has not started yet. Wait 30 s and Connect again, or reboot the Pi |
| Run Configurations has no `10.0.0.1` target | Connect it in Target Navigator first, then reopen the configuration |

## ▶️ Running the programs

| What you see | Fix |
| --- | --- |
| `./pkt_server: Permission denied` | `chmod +x pkt_server pkt_client pkt_monitor` |
| `cannot execute` / `syntax error` on the Pi | It was built for the laptop. Copy the files from `build/` made by `make` (`qcc -Vgcc_ntoaarch64le`) |
| Server: "may not create public channels" / Operation not permitted | Run the server as root: `su` (password `root`), then `./pkt_server`. The client can stay `qnxuser` |
| Server: `Another pkt_server is already running` | `slay pkt_server`, or Terminate ■ the old console |
| Client: `cannot connect to server` | Start the server first, on the **same** Pi; check it printed `registered as "pkt_sanitizer"` |
| Client: `[batch] cannot open capture '/tmp/…'` | The Pi rebooted and `/tmp` was emptied. Copy the captures again |
| Client: `packet_no must be 1..N` | Use the No. from the file you actually send (numbers change after Export Specified Packets) |
| Client: `[batch] cannot create …output_masked.pcap` | The folder of the input capture is read-only. Put the capture in `/tmp` |
| Client: `server statistics not available` | The server printed a `[stats]` error and runs without shared memory. Everything else still works |
| Momentics: no output files where you expect them | They are next to the **input capture** on the Pi, not in the project folder. Refresh `/tmp` in the Target File System Navigator |

---

➡️ **Done!** Back to the [main README](../README.md), or try your own capture with [04 · Record with Wireshark](04_wireshark_recording.md).

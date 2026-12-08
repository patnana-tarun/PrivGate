# Video script: 2:50 shot list

[Main README](../README.md) · [Pi to-do list](TEAM_TODO.md) (Part 9 is the recording step) · [Devpost text](DEVPOST.md)

Rules: public on YouTube, **under 3:00** (target 2:50), shows the **Pi running it**, a caption for every number, no music or logos we have no rights to. Judges may watch once, so the dashboard is on screen inside the first 20 seconds. Use only numbers that exist in [VALIDATION.md](VALIDATION.md) at recording time; where a Pi number is still pending, show the laptop number and label it "laptop".

Setup for every shot: Pi at `10.0.0.1` running `privgw-sup -- privgw ...` and `privgw-web` (steps 6.1 to 6.4 of TEAM_TODO), simulator running on the laptop, dashboard open at `http://10.0.0.1:8088/?theme=dark`.

| Time | Shot | Command / action | Narration | Caption |
| --- | --- | --- | --- | --- |
| 0:00 to 0:08 | **Problem.** A terminal on a test-bench log: a scrolling raw capture with a fake password and VIN in view | `strings raw_demo.pcap \| grep -i -E "password\|vin"` (on a demo file of fake data) | "A test bench logs everything on the vehicle network. That includes the driver, the VIN and the passwords." | "Fake data. Test benches record everything." |
| 0:08 to 0:20 | **Live dashboard.** Full-screen dashboard, raw on the left, clean on the right, counters moving | Simulator running: `python3 tools/vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 600` | "PrivGate runs on a Raspberry Pi with QNX 8.0. Left: what the car network sent. Right: what gets stored. Records everything except the person." | "PrivGate: real-time privacy filter for vehicle data loggers, on QNX 8.0" |
| 0:20 to 0:35 | **The Pi.** Phone shot: the Pi, the Ethernet cable, a monitor with the dashboard | Phone on a stand, then cut back to the screen | "A passive tap: it cannot send traffic. One cable from the laptop that plays the fake fleet." | "Raspberry Pi 4/5 · QNX 8.0 · passive tap" |
| 0:35 to 0:50 | **Architecture.** `docs/images/architecture.svg` full screen, then zoom on privgw | Static image; highlight privgw, then privgw-sup | "Four parts. privgw holds the raw data and nothing else ever does. A supervisor watches it. The dashboard and the resource manager only ever see clean data." | "Raw data lives only inside privgw" |
| 0:50 to 1:15 | **Kill test.** Split screen: Pi terminal and dashboard. Crash it, then freeze it | `kill -9 $(cat results/privgw.pid)` then `kill -STOP $(cat results/privgw.pid)`; `cat results/restarts.csv` | "We kill the gateway. The supervisor notices through a missed heartbeat pulse and restarts it. Then we freeze it: the heartbeat stops and it is restarted anyway. Traffic is back within a second." | "Restart counter on the dashboard. Laptop test: 10x kill -9 and 10x kill -STOP, all recovered, max downtime about 200 ms. <!-- FILL: Pi number if measured -->" |
| 1:15 to 1:35 | **Policy switch.** Click the strict button, or type the command; a VIN and GPS value change on the clean side | `cat /dev/privgw/policy` then `echo strict > /dev/privgw/policy` | "The policy is a file. Standard keeps the VIN maker code and two GPS decimals. Strict masks all of it. Only root can write the file." | "/dev/privgw/policy: a QNX resource manager" |
| 1:35 to 1:55 | **AI catch.** The AI catches panel with a key name and score; the raw side shows a random-looking value under an unknown key | Simulator `--ai-rate 0.3` is already running; point at the AI catches panel; `cat /dev/privgw/recent` | "A key the rules have never seen: diag_blob. A small on-device model scores the value, 33 features, 631 nanoseconds a call on the laptop, and masks it. It reports the key and score, never the value." | "On-device model: held-out recall 0.928, false-positive rate 0.061 (laptop)" |
| 1:55 to 2:20 | **Wireshark before and after.** Two windows, same packet, filter on the login | `wireshark input.pcap &` and `wireshark pi_out/*.pcap &`, filter `mqtt \|\| http.request.method == "POST"` | "Same packet, before and after. The password is stars, the speed and fault codes are untouched, and Wireshark still decodes it." | "password=********* · speed and fault codes kept" |
| 2:20 to 2:30 | **Results.** Black screen, three captions one by one | `python3 tools/check_leaks.py -m demo.jsonl --policy standard pi_out/` (show the summary line) | "Zero leaked canaries in the stored files" (say this only if the final result is 0) | "0 of 14,316 fake secrets leaked · 0 decoys changed · 55 of 55 stream tests, also under TSan and ASan · replay: about 150,000 frames in 0.7 s (laptop)" |
| 2:30 to 2:42 | **Where QNX is used.** The table from the README on screen | Static slide, readable font | "bpf on io-sock for capture. A resource manager for the files. name_attach and pulses for the heartbeat. Real-time priorities, ClockCycles, posix_spawn." | "Capture 21 · pipeline 20 · writer 12 · supervisor 30 (SCHED_RR)" |
| 2:42 to 2:50 | **Close.** Logo-free title card with the repo link | Static | "PrivGate. Test benches record everything. PrivGate records everything except the person." | "github link · tag v1.0-hackathon · all data is synthetic" |

Total: 2:50. If it runs long, cut the 0:20 to 0:35 Pi shot to 8 seconds, never the kill test, the AI catch or the results.

## Recording tips

- **Screen:** OBS Studio (`sudo apt install obs-studio`), 1920x1080, 30 fps, one scene per row of the table. Record the dashboard in a browser window at 100 % zoom.
- **Pi:** a phone on a stand, landscape, for the shots that must show the real board and cable. Wipe the lens and keep the screen of the Pi legible in frame.
- **Dashboard:** open `http://10.0.0.1:8088/?theme=dark` (`?theme=light` for a bright room). Dark theme survives video compression better.
- **Fonts:** terminal font at least 18 pt, dashboard browser zoom 125 percent, high contrast. Hide the browser bookmarks and notifications.
- **Run order:** rehearse Part 6 of [TEAM_TODO.md](TEAM_TODO.md) once. Start the simulator 30 seconds before recording so the counters are not zero.
- **Data:** only the simulator's fake data. No real names, plates, VINs or brand logos on screen. Maker codes shown must be the invented `ZQX`, `PGV`, `NWF`.
- **Captions:** every number gets a caption with the word "laptop" or "Pi". Use YouTube's subtitle editor for spoken text.
- **Sound:** your own voice only, no music. Record narration in a quiet room after the screen takes.
- **Backup:** record the kill test as its own slower clip (TEAM_TODO 8.4). Judges may want it at normal speed.
- **Check:** upload as Public, open it logged out, confirm the length is under 3:00.

# Demo video plan: 2:50, step by step

[Main README](../../README.md) | [Pi to-do list](TEAM_TODO.md) (Part 9 is the recording step) | [Devpost text](DEVPOST.md)

**Rendered video:** [video/PrivGate_demo.mp4](video/PrivGate_demo.mp4) (2:55, 1080p30, screen takes recorded live from the Pi 4 on 14 Dec 2026). Version 2 (15 Dec 2026) adds a 7 s title card with the team, an English voice-over generated with Kokoro-82M (Apache-2.0, voice `af_heart`, run locally), new captions synchronised to the voice (burned in, and as [video/PrivGate_demo.srt](video/PrivGate_demo.srt) for YouTube) and chapter labels. The captured screens are unchanged; shots are only re-timed (0.8× to 1.35×) to fit the narration. Every spoken number is from the fact sheet in section 4. The first render (2:47, captions only, no audio) is in the git history (commit `16f373c`). Shot 3 still shows the Pi's terminal in place of phone B-roll.

**The story in one line:** test benches record everything, PrivGate on QNX masks the person live on the edge device, we try to break it on camera, and the data stays safe.

**Hard rules:** public on YouTube, **under 3:00** (target 2:50), the **real Pi is on camera**, live dashboard inside the **first 20 seconds**, a caption on every number saying where it was measured (Pi or laptop), only synthetic data, no music or logos we have no rights to.

## 1. Which shot shows each judging criterion

| Judging criterion | Shot that proves it |
| --- | --- |
| Stage One: really uses QNX 8.0 | Pi B-roll (3), policy as a file (6), "Built on QNX" card (10) |
| Technological Implementation | Kill test (5), policy as a file (6), Wireshark before and after (8) |
| Design | Dashboard reveal (2), architecture in three steps (4) |
| Potential Impact | Hook (1), proof card (9), close (11) |
| Innovation & AI | On-device AI catch (7), "we attacked it ourselves" (9) |

## 2. Shot list

Narration uses general names (the gateway, the watchdog, the dashboard), the same as the architecture diagram. Commands appear on screen only where they are the point of the shot.

| # | Time | On screen | Action | Narration | Caption |
| --- | --- | --- | --- | --- | --- |
| 1 | 0:00–0:07 | **Hook.** A terminal full of raw log text; zoom on a fake password and VIN | `strings raw_demo.pcap \| grep -i -E "password\|vin"` on a file of fake data. Highlight the two values in yellow in the edit | "Every vehicle test bench records everything on the network: VINs, driver IDs, GPS, even passwords. And those logs get shared for weeks." | "All data in this video is synthetic" |
| 2 | 0:07–0:20 | **Reveal.** The dashboard full screen, dark theme, counters moving | Simulator already running for 30 s. Slow zoom from the whole page to one message pair | "PrivGate removes the person before anything touches the disk. Left: what the bench sent. Right: what was stored. Live, on a Raspberry Pi running QNX 8.0." | "PrivGate: real-time privacy filter for test-bench logs, on QNX 8.0" |
| 3 | 0:20–0:28 | **The hardware.** Phone shot: Pi 4, one Ethernet cable, laptop beside it | Phone on a stand; slow pan along the cable | "One cable, a passive tap. It listens and never transmits." | "Raspberry Pi 4 · QNX 8.0" |
| 4 | 0:28–0:48 | **Architecture in three beats.** `docs/images/architecture.png` full screen | Reveal or highlight column 1, then 2, then 3 (zoom or dim the rest). On beat 2, zoom on the dashed "Privacy Gateway" box | "Raw traffic comes in. Inside the privacy gateway, the only place raw data ever exists, every frame is captured, decoded, masked by rules and an on-device AI model, and written clean. Everything else only ever sees clean data." | "Raw data never leaves the gateway" |
| 5 | 0:48–1:12 | **Kill test.** Split screen: Pi terminal left, dashboard right | `kill -9 $(cat results/run/privgw.pid)`, then the hang test `kill -USR1 $(cat results/run/privgw.pid)`. Circle the Restarts counter as it goes up | "Let's crash it. The watchdog misses the heartbeat and restarts the gateway. Now we freeze it: the heartbeat stops, and it's restarted again. Traffic keeps flowing." | "Measured on the Pi 4: back in about 0.4 s after a crash, 0.4 s after a hang" |
| 6 | 1:12–1:32 | **The policy is a file.** Pi terminal, then the dashboard's stored side | `cat /dev/privgw/policy`, then `echo strict > /dev/privgw/policy`. Zoom on a VIN and GPS value as they change on the stored side; then click Standard on the dashboard | "On QNX, the privacy policy is just a file, served by a resource manager. Standard keeps the VIN maker code and rough GPS. Strict masks all of it, live." | "/dev/privgw/policy · QNX resource manager" |
| 7 | 1:32–1:52 | **AI catch.** The Model catches panel, then the matching raw message | Simulator runs with `--ai-rate 0.3` (the default). Zoom on a key no rule knows and its score | "Here's a key no rule has ever seen. A tiny model running on the device scores the value, decides it's a secret and masks it, and it reports the key and the score, never the value." | "On-device model: recall 0.928, false-positive rate 0.061 on held-out secret types (laptop). Per-call time: as shown live on the dashboard" |
| 8 | 1:52–2:12 | **Before and after in Wireshark.** Two windows side by side, the same login packet | Open the raw demo capture and a clean file from the Pi; filter `mqtt \|\| http.request.method == "POST"` | "Same packet, before and after. The password is stars, while speed and fault codes stay untouched, and Wireshark still decodes everything." | "Same length masking: tools still work" |
| 9 | 2:12–2:34 | **Proof card.** Black background, numbers appear one by one | Show the leak checker's summary line from the Pi run, then the cards | "Then we tried to break it. We planted over sixteen thousand fake secrets and ran our own attacks on the Pi. They found five leaks, we fixed them all, and re-ran: zero secrets reached the disk." | "Pi 4, strict policy: 0 of 16,318 planted secrets stored · 0 of 95 harmless values changed · 5 leaks found by our own attacks, fixed and re-tested" |
| 10 | 2:34–2:43 | **Built on QNX 8.0.** The five dark chips from the diagram, enlarged | Static card | "Built on QNX: real-time scheduling, pulse messaging, a resource manager, BPF capture and process spawning." | "QNX 8.0 · Raspberry Pi 4" |
| 11 | 2:43–2:50 | **Close.** Logo, tagline, repo link | Static | "Test benches record everything. PrivGate records everything except the person." | Repo link · "All data is synthetic" |

**Total 2:50.** If it runs long, shorten shot 3 to 5 s and shot 10 to 6 s. Never cut the reveal (2), the kill test (5), the AI catch (7) or the proof card (9).

**Optional CAN shot (swap with shot 3 only if the Pi 4 CAN HAT run passes, AT-12):** the Pi with the CAN HAT, the CAN card on the dashboard, a VIN frame stored as `*`. Narration: "The same gateway on the CAN bus, listen-only." Until then, the CAN path is laptop-verified only: do not show it as running on the Pi.

## 3. Step by step: from setup to upload

### Step 1: Prepare (once, the day before)

1. Pi 4 flashed with the QNX 8.0 image, PrivGate deployed: `sh tools/pi/deploy.sh` (TEAM_TODO Part 5).
2. Make `raw_demo.pcap` for shots 1 and 8: a short capture of the simulator's fake traffic on the laptop.
3. Desktop clean-up: hide bookmarks, notifications, the taskbar clock and personal folder names. Terminal font 18 pt or larger, dark theme. Browser zoom 125 %.
4. Open `docs/images/architecture.png` (3200 × 1800) in the editor for shot 4.
5. Write the script on one page and print it.

### Step 2: Rehearse (30 min)

1. On the Pi, as root: `sh tools/pi/pi_check.sh`, then `sh tools/pi/demo_up.sh`.
2. On the laptop: `python3 tools/vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 1800 --manifest demo.jsonl`.
3. Open `http://10.0.0.1:8088/?theme=dark`. Run shots 5 to 8 once with a stopwatch. Confirm the restart counter and the policy change are visible on screen.
4. `sh tools/pi/demo_down.sh`, then start again so the recording begins from a fresh state.

### Step 3: Record the screen takes

- OBS Studio, 1920 × 1080, 30 fps, one recording per shot; take each shot 2 or 3 times.
- Start the simulator 30 s before recording so the counters are not zero.
- Shot 5: also record a slow, uncut version of the kill test as a separate backup clip (TEAM_TODO 8.4).
- Shot 9: run `python3 tools/check_leaks.py --manifest demo.jsonl --policy strict out/` on the strict run and record the summary line. Use the numbers in the fact sheet below unless the new run is better and verified.

### Step 4: Record the hardware B-roll

Phone landscape on a stand, lens wiped, good light. Film the Pi, the cable and the laptop with the dashboard (8–10 s, slow and steady). A second take with a hand plugging in the cable makes a good opening alternative.

### Step 5: Record the voice-over

Quiet room, phone or headset microphone 15 cm away, one take per shot. Speak slower than feels natural. No music. (The submitted render uses a synthetic voice instead, see the note at the top.)

### Step 6: Edit (any free editor: DaVinci Resolve, Clipchamp, Shotcut)

1. Lay out the shots in order on the narration track; cut silences.
2. Visual polish that makes it feel finished:
   - zoom to the exact value on screen (password, VIN, restart counter) instead of showing full screens;
   - a yellow highlight box (the brand color) on every value being masked;
   - number cards on a black background, one number per card, 1.5 s each;
   - a hard cut (no transition) on the `kill -9` Enter key for impact;
   - the same font for all captions; captions in the lower third, never over the data.
3. Shot 4: dim columns 2 and 3 while column 1 is narrated, and so on (three copies of the PNG with a dark overlay).
4. Export 1080p, H.264.

### Step 7: Captions and upload

1. Upload to YouTube as **Public**. Title: "PrivGate: real-time privacy filter for vehicle test-bench logs on QNX 8.0 (Raspberry Pi)".
2. Use YouTube's subtitle editor: paste the narration, auto-sync, fix the timing.
3. Thumbnail: the architecture PNG or the dashboard screenshot, not a terminal.
4. Open the link logged out, check that the length is under 3:00 and that the captions are right.
5. Put the link in the Devpost form and the README.

## 4. Fact sheet: the only numbers allowed in the video

| Claim | Value | Measured on | Source |
| --- | --- | --- | --- |
| Planted secrets stored, strict policy | 0 of 16,318; 0 of 95 harmless values changed | Pi 4, 14 Dec 2026 | `results/pi/2026-12-14_strict_edge_cases/NOTES.md` |
| First live run, standard policy | 0 of 6,319 leaked, 4,731 frames, 0 drops | Pi 4, 13 Dec 2026 | `results/pi/2026-12-13_first_live_run/` |
| Leaks found by our own attacks on the Pi | 5 found, all fixed and re-tested | Pi 4 | same strict edge-case notes |
| Recovery after a crash / a hang | 371–592 ms / 417–422 ms in 5 takes (about 0.4 s each); the 13 Dec build took 1,150 ms after a crash | Pi 4, 14 Dec 2026 | `results/pi/2026-12-14_video_takes/NOTES.md` |
| Recovery, 10 crashes + 10 hangs | 20 of 20, max 202 ms | **laptop** | `docs/VALIDATION.md` |
| On-device model | recall 0.928, false-positive rate 0.061; 631 ns per call | **laptop** | `docs/VALIDATION.md` (AT-7) |
| CAN bus | 0 of 732 canary checks leaked | **laptop** | `docs/VALIDATION.md` (AT-12) |

**Do not say:** any board but the Pi 4 (every run is on a Pi 4), "GDPR compliant", "guaranteed", "safety-certified", "zero latency", or 202 ms as a Pi number. Do not show the CAN path as running on the Pi until AT-12 passes. Before shot 6, confirm on the Pi that a policy change survives a restart before claiming it.

## 5. If something goes wrong on recording day

| Problem | Fallback |
| --- | --- |
| Dashboard shows "waiting for data" | Check the simulator target IP and that `demo_up.sh` printed "running"; restart with `demo_down.sh` + `demo_up.sh` |
| The kill test takes longer than expected | Keep it in; the caption uses the measured Pi number, and real recovery is more convincing than a perfect one |
| The Pi crashes or the network drops mid-take | Re-take that shot only; every shot is a separate recording |
| Video runs over 2:50 | Cut shot 3, then shorten shot 10. Never the core four |

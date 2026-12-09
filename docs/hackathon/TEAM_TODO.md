# PrivGate: your step-by-step to-do list

This list covers **everything a person has to do**: hardware, accounts, measurements, video and submission.
The code, tests, dashboard, simulator and docs are already in this repository.
Work top to bottom and tick each box. Every step says **where** you type it:

| Icon | Where |
| --- | --- |
| | Laptop terminal (Ubuntu, **Ctrl+Alt+T**), inside the project folder |
| | On the Raspberry Pi (over `ssh`, or its own keyboard and screen) |
| | In a web browser |
| | Something the whole team does together |

**Deadline:** Devpost closes **Tue 15 Dec 2026, 2:00 pm ET = 12:30 am IST on 16 Dec**. Team target: **6 pm IST on 15 Dec**.

> If a command fails, read the last 5 lines of its output, then look in [09: Troubleshooting](../batch/09_troubleshooting.md) and the table at the end of this page.

---

## The week at a glance

| Day | Do these parts | Gate (you are on track when…) |
| --- | --- | --- |
| Tue 8 Dec | Part 1, Part 2, Part 3 | **G0:** `tcpdump` or `privgw` sees packets on the Pi |
| Wed 9 Dec | Part 4 | Laptop tests all pass; QNX build works |
| Thu 10 Dec | Part 5 | **G1:** a live login is masked in a clean pcap on the Pi |
| Fri 11 Dec | Part 6; CAN person: Part 7b steps 7b.1 to 7b.6 on the Pi 4 | Dashboard shows raw vs clean, AI catch visible. **C0:** both MCP2515 answer (`MODE=check`) |
| Sat 12 Dec | Part 7 (tests), Part 7b (CAN self-test, AT-12), start the 2-hour soak overnight | **G2:** full demo end to end. **C1:** CAN self-test, 0 leaks. **Feature freeze 8 pm IST** |
| Sun 13 Dec | Part 8 (evidence), Part 9 (record video) | Someone outside the team builds it from the README |
| Mon 14 Dec | Part 9 (edit + upload), Part 10 (Devpost draft) | Public video under 3:00 |
| Tue 15 Dec | Part 10 (submit), Part 11 (checklist) | Devpost shows **Submitted** |

---

## Part 1: Accounts and paperwork (30 min, today)

- [ ] **1.1 Devpost team.** Every member logs in at [qnx.devpost.com](https://qnx.devpost.com/), clicks **Join hackathon**, and the project owner invites the other two under **Manage team**. All 3 must appear before you submit.
- [ ] **1.2 Written OK for the base code.** The starting code (QNX Packet Sanitizer) belongs to one member. Ask them to post one line in your team chat, e.g. *"I, <name>, agree that PrivGate may use and extend my QNX-Packet-Sanitizer repository for the QNX hackathon."* Screenshot it and keep it.
- [ ] **1.3 Licence.** The repo has an MIT `LICENSE`. The base-code owner must agree with MIT (or pick Apache-2.0 and replace the file). Write the decision in the team chat.
- [ ] **1.4 QNX accounts.** Each member who builds for QNX needs their own free myQNX account and **non-commercial** SDP 8.0 licence: follow [02: Laptop setup, step 3](../batch/02_laptop_setup.md). The licence can take up to 1 hour to appear, so start it now.
- [ ] **1.5 GitHub.** Decide whose GitHub account holds the public repo (normally the base-code owner). Everyone else gets **Write** access (Repository → Settings → Collaborators).

## Part 2: Laptop setup (1–2 h, mostly waiting for downloads)

- [ ] **2.1 Base tools.**
  ```sh
  sudo apt update
  sudo apt install -y build-essential git openssh-client wireshark python3 python3-venv curl
  ```
- [ ] **2.2 QNX SDP 8.0.** Install it with the QNX Software Center into `~/qnx800` (full steps: [02: Laptop setup, steps 4–6](../batch/02_laptop_setup.md)). Then check:
  ```sh
  source ~/qnx800/qnxsdp-env.sh
  qcc --version              # must print a version, not "command not found"
  ```
  Add the `source` line to the end of `~/.bashrc` so every new terminal has `qcc`.
- [ ] **2.3 Python tools for the ML part and the plots** (only needed by whoever retrains the model or makes plots):
  ```sh
  cd ~/path/to/NPS-main                 # the project folder
  python3 -m venv .venv
  .venv/bin/pip install scikit-learn numpy matplotlib m2cgen
  ```
- [ ] **2.4 Laptop tests** (no QNX or Pi needed):
  ```sh
  make host-test
  ```
  Pass = the last line says `[host-test] ALL TEST TARGETS PASSED`. If one target fails, copy its last 20 lines to the team chat.
- [ ] **2.5 QNX build:**
  ```sh
  make
  ls build/                 # privgw  privgw-sup  privgw-web  bench_sink  cpu_hog  (+ pkt_server, pkt_client, pkt_monitor)
  file build/privgw         # must say "ARM aarch64"
  ```
  If `make` stops in a file under `pkt_gateway/src/` or `privgw_sup/src/`, that is QNX-only code that could not be compiled before you had the SDP. Send the **first** error line to the team chat: these are usually one-line fixes.

## Part 3: Raspberry Pi hardware (1–2 h)

### What you need

| Item | Notes |
| --- | --- |
| Raspberry Pi 4 (2/4/8 GB) **or** Pi 5 | Check which one you have (3.1) |
| microSD card, 16 GB or more | The QNX image is about 12.5 GB |
| Official USB-C power supply | Pi 4: 5.1 V / 3 A. Pi 5: 5.1 V / 5 A (27 W) |
| Ethernet cable | Laptop ↔ Pi directly. A USB-Ethernet adapter on the laptop is fine |
| micro-HDMI cable, monitor, USB keyboard | Very helpful the first time, and for filming the Pi in the video |
| Card reader | For flashing the card on the laptop |

**CAN bus (Part 7b), Raspberry Pi 4 only.** The CAN code drives the HAT's chips through the Pi 4's own SPI registers, so it runs on a **Pi 4** (it refuses to start on a Pi 5). If your Ethernet board is a Pi 5, use a second Pi, a Pi 4, for CAN, or run everything on the Pi 4.

| Item | Notes |
| --- | --- |
| Raspberry Pi 4 with the QNX 8.0 Pi 4 image | Same setup as above (3.2 to 3.7); its own microSD card |
| **Waveshare 2-CH CAN HAT** (the **MCP2515** version, not the "CAN FD HAT" with MCP2518FD) | Two CAN channels on SPI0: CAN0 = CE0, CAN1 = CE1, 16 MHz crystal. Has a 120 Ω termination switch or jumper per channel |
| 2 short wires (about 10–30 cm), twisted if you can | Self-test: CAN0 H ↔ CAN1 H, CAN0 L ↔ CAN1 L on the screw terminals |
| Optional: USB-CAN adapter with **slcan** firmware (CANable, or any "Lawicel / slcan" adapter) | Desk-bus test from the laptop (7b.9). Not needed for the self-test |
| Small flat screwdriver | For the screw terminals |

- [ ] **3.1 Which Pi is it?** Look at the board: a **Pi 5** has a "Raspberry Pi 5" print, a fan header and a small power button near the USB-C port. A **Pi 4** has neither. Write the answer in the team chat. It matters because the QNX image and the **Ethernet interface name** differ.
- [ ] **3.2 Get the QNX image for your Pi.** Use the image from your SDP install (`~/qnx800/images/…/rpi4/` for Pi 4) or the **QNX Quick Start Target Image** for Pi 4 / Pi 5 from the QNX Everywhere pages (see Sources at the end of the hackathon document). Pi 5 needs the Pi 5 image.
- [ ] **3.3 Flash the card** with Raspberry Pi Imager → **Use custom** → the image → your SD card. Full steps: [05: Raspberry Pi setup, step 1](../batch/05_raspberry_pi_setup.md).
- [ ] **3.4 Fixed addresses**: Pi `10.0.0.1`, laptop `10.0.0.2`. Follow [05: steps 2 and 3](../batch/05_raspberry_pi_setup.md).
- [ ] **3.5 First boot** and log in as `qnxuser` / `qnxuser` ([05: step 4](../batch/05_raspberry_pi_setup.md)).
- [ ] **3.6 Find the Ethernet interface name.** 
  ```sh
  ifconfig -l                # lists interfaces, e.g. "lo0 genet0"
  ifconfig                   # the one with inet 10.0.0.1 is your Ethernet port
  ```
  Pi 4 is normally `genet0`. **On a Pi 5 the name is different:** use whatever `ifconfig` shows. Below, replace `genet0` with your name.
- [ ] **3.7 Link test.** `ping -c 3 10.0.0.1` then `ssh qnxuser@10.0.0.1` (if ssh complains about MAC/algorithms: `ssh -m hmac-sha2-256 qnxuser@10.0.0.1`).
- [ ] **3.8 Gate G0: can the Pi capture packets?** as root (`su`, password `root`):
  ```sh
  ls -l /dev/bpf*            # must exist
  tcpdump -i genet0 -c 5     # if tcpdump exists on your image
  ```
  meanwhile: `ping 10.0.0.1`. Pass = 5 packets printed. If `tcpdump` is not on the image, skip it: step 5.3 tests capture with `privgw` itself.
  No `/dev/bpf`? Write it in the chat; fallback plan in the hackathon document, Part 9 (record with `tcpdump -w` and replay).

## Part 4: Copy PrivGate to the Pi →(15 min)

On the Pi you keep the same layout as the repo (`build/` for programs, `tools/` for scripts), because the test scripts look for `build/privgw`, `build/privgw-sup` and `build/cpu_hog`.

> **Fast path (recommended):** `sh tools/pi/deploy.sh` builds with `make` and copies everything (binaries, dashboard, scripts with Unix line endings, the QNX ssh MAC option) to `qnxuser@10.0.0.1:~/privgw`. Then as root: `cd /data/home/qnxuser/privgw && PI_MODEL="Raspberry Pi 5 8GB" sh tools/pi/pi_check.sh`. It checks root, binaries, `/dev/bpf`, the interface name (Pi 5: probably `cgem0`), the laptop link, disk space and temperature, and writes `results/env.txt` for the evidence pack. Fix every `FAIL` before going on. Steps 4.1–4.3 below are the manual way.

- [ ] **4.1 Make the folders on the Pi.** 
  ```sh
  ssh qnxuser@10.0.0.1 'mkdir -p ~/privgw/build ~/privgw/tools ~/privgw/out ~/privgw/results'
  ```
- [ ] **4.2 Copy the programs, the dashboard and the test scripts.** 
  ```sh
  scp build/privgw build/privgw-sup build/privgw-web build/bench_sink build/cpu_hog \
      qnxuser@10.0.0.1:~/privgw/build/
  scp -r privgw_web/www qnxuser@10.0.0.1:~/privgw/build/www     # the dashboard looks for www/ next to its binary
  scp tools/at5_latency.sh tools/at6_fault_test.sh tools/at8_resmgr_test.sh tools/at9_soak.sh \
      qnxuser@10.0.0.1:~/privgw/tools/
  ```
- [ ] **4.3 Make them executable.** `cd ~/privgw && chmod +x build/* tools/*.sh && ls build`

Every time the code changes: `make` on the laptop, then repeat 4.2.
All commands below assume you are in `~/privgw` on the Pi. As root, `~` is root's home, so use `cd /data/home/qnxuser/privgw` (or whatever `pwd` printed as qnxuser).

## Part 5: First live run (Gate G1) (30 min)

You will use **3 terminals**: two `ssh` sessions to the Pi and one on the laptop.

- [ ] **5.1 Terminal A (Pi): the sink** accepts the simulator's connections so the TCP traffic really flows.
  ```sh
  cd ~/privgw && build/bench_sink -s 10      # MQTT 1883, HTTP 8080, UDP 5555; prints counters every 10 s
  ```
- [ ] **5.2 Terminal B (Pi, as root):** `su` (password `root`), then:
  ```sh
  cd /data/home/qnxuser/privgw     # the folder `pwd` showed in terminal A
  build/privgw -i genet0 -o ./out -s 8M -k 0 --policy standard     # -k 0 = keep every file
  ```
  It prints its settings and then a status line. Root is needed for `/dev/bpf` and for `/dev/privgw`.
- [ ] **5.3 Terminal C (laptop): the fake vehicle fleet.**
  ```sh
  python3 tools/vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 60 --manifest run1.jsonl
  ```
- [ ] **5.4 Stop `privgw`** with **Ctrl+C** in terminal B after the simulator finishes. It closes its file.
- [ ] **5.5 Copy the clean files back and check them.** 
  ```sh
  mkdir -p pi_out && scp 'qnxuser@10.0.0.1:~/privgw/out/*.pcap' pi_out/
  python3 tools/check_leaks.py -m run1.jsonl --policy standard pi_out/
  wireshark pi_out/*.pcap &
  ```
  **G1 passes** when `check_leaks.py` reports **0 leaked canaries, 0 decoys changed**, and in Wireshark a login shows `password=*********`.
  Leaks? Save `run1.jsonl` and the pcap and share them: each leak becomes a new test case (never hide it).

## Part 6: The full demo with dashboard and supervisor (Gate G2) 

> **One command (recommended, also for the video):** as root `sh tools/pi/demo_up.sh` starts `bench_sink`, `privgw-sup` → `privgw` (live capture on the detected interface) and `privgw-web`, waits for `/dev/privgw/stats` and prints the laptop command and the kill-test command. `POLICY=strict` or `IFACE=cgem0` override the defaults. Stop everything with `sh tools/pi/demo_down.sh` (the clean `.pcap` files are closed properly). Logs and the restart CSV are in `results/run/`. Steps 6.1–6.3 below are the manual way.

- [ ] **6.1 Terminal A (Pi):** `build/bench_sink -s 10` (as before).
- [ ] **6.2 Terminal B (Pi, root):** start the gateway **under the supervisor**:
  ```sh
  build/privgw-sup --log ./results/restarts.csv --pidfile ./results/privgw.pid -- \
      build/privgw -i genet0 -o ./out -s 8M -k 10 \
      --policy standard --prio-cap 21 --prio-pipe 20 --prio-wr 12
  ```
- [ ] **6.3 Terminal D (Pi, root):** the dashboard server, reachable only on the bench cable (root is needed for the policy buttons):
  ```sh
  build/privgw-web -p 8088 -b 10.0.0.1 --dev /dev/privgw --raw-url http://10.0.0.2:8090/raw
  ```
- [ ] **6.4 Terminal C (laptop):** a longer simulator run:
  ```sh
  python3 tools/vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 600 --manifest demo.jsonl
  ```
- [ ] **6.5 Open `http://10.0.0.1:8088`** on the laptop. You should see the tape (each message as sent by the laptop on the left, as stored by the Pi on the right), then traffic, masks by type, model catches and latency.
- [ ] **6.6 Try the QNX features by hand** (another ssh session):
  ```sh
  cat /dev/privgw/stats                 # one JSON line of live numbers
  cat /dev/privgw/recent
  cat /dev/privgw/policy                # standard
  echo strict > /dev/privgw/policy      # as root; the dashboard switches to strict
  echo standard > /dev/privgw/policy
  kill -9 $(cat results/privgw.pid)     # crash it: the supervisor restarts it
  kill -USR1 $(cat results/privgw.pid)  # test hook: the L4 thread hangs 3 s -> missed heartbeats -> restart
  ```
  After each kill, the dashboard's **restarts** counter goes up and traffic continues within about a second.

## Part 7: Acceptance tests on the Pi (Saturday)

Run each test, save its output in `results/`, and copy it to the laptop. **Only real numbers go into the repo.**
Write down for every run: Pi model, QNX image version (`uname -a` on the Pi), and temperature if you can read it.

| Test | What to run | Pass rule | Save to |
| --- | --- | --- | --- |
| **AT-2** live capture, 10,000 numbered packets | Pi: `build/privgw -i genet0 -o ./out_at2 -k 0` as in 5.2. Laptop: `python3 tools/vehicle_sim.py --target 10.0.0.1 --numbered 10000 --rate 500`, then `cat /dev/privgw/stats` on the Pi, copy `out_at2/` back and run `python3 tools/check_leaks.py -m /dev/null --numbered 10000 out_at2/` | sent = captured + counted drops (`drops_bpf` + `drops_ring` in the stats); the clean pcaps open in Wireshark | `results/at2/` |
| **AT-3** canaries, every rule and split | Pi: gateway as in 6.2 with `-k 0`. Laptop: `python3 tools/vehicle_sim.py --target 10.0.0.1 --split --count 2000 --rate 20 --manifest at3_split.jsonl` and `python3 tools/vehicle_sim.py --target 10.0.0.1 --duration 300 --rate 20 --manifest at3_run.jsonl`; copy `out/` back; `python3 tools/check_leaks.py --policy standard --json at3.json -m at3_split.jsonl -m at3_run.jsonl out/` | **0** canaries found | `results/at3/` |
| **AT-4** decoys | Same run as AT-3 (decoys are in every message) | **0** decoys changed | `results/at3/` |
| **AT-5** latency under CPU load | Pi (root), no gateway running, simulator sending at a steady rate: `PRIVGW_ARGS="-i genet0 -o /tmp/at5_out -q" sh tools/at5_latency.sh` (defaults: 4 scenarios × 5 min × 3 repeats ≈ 1 h; quick try: `DURATION=60 REPEATS=1`) | Percentiles and loss reported with setup | `results/latency/` |
| **AT-6** kill test | Pi (root), **no** gateway running (the script starts its own under the supervisor), simulator sending: `PRIVGW_ARGS="-i genet0 -o ./out_at6 -k 0 -q" SUP_ARGS="--backoff-ms 50" sh tools/at6_fault_test.sh`; then copy `out_at6/` back and run `check_leaks.py` on it | 20 of 20 recoveries; 0 raw canaries | `results/fault/` |
| **AT-8** resource manager | Pi (root), with the gateway running as in 6.2: `sh tools/at8_resmgr_test.sh` (it also tries a non-root write; if it cannot, it prints the manual check) | Everything works; non-root write refused | `results/resmgr/` |
| **AT-9** soak | Pi (root): start 6.2 + simulator at demo rate for 2 h, and `PIDFILE=results/privgw.pid HOURS=2 sh tools/at9_soak.sh` | Memory flat, 0 crashes | `results/soak/` |
| **AT-10** fresh-eyes build | A friend outside the team follows the README on a clean Ubuntu laptop | Builds and runs the replay demo without help | note in `docs/VALIDATION.md` |
| **AT-12** CAN bus | Part 7b (self-test on the Pi 4, then `check_leaks.py` on the laptop) | **0** canaries; CAN0 reports LISTEN-ONLY (or NORMAL only in self-test mode) | `results/at12/` |
| **AT-11** red team | Each member + 2–3 volunteers get 1 hour to sneak a fake secret past PrivGate (send it with their own script or edit `vehicle_sim.py`) | Every success becomes a test case; publish score before/after fixes | `results/redteam.md` |

Copy results back: `scp -r qnxuser@10.0.0.1:~/privgw/results/* results/`
Make the plots: `.venv/bin/python tools/plot_results.py` → `results/plots/*.png`

## Part 7b: CAN bus on the Pi 4 (optional, half a day)

One person can do this in parallel with Part 7. Everything was tested on the laptop (`make host-test-can`); the Pi 4 run is the new part. **Stop at any step that fails, post the last 5 lines in the chat, and carry on with the Ethernet demo**: CAN is extra, not on the critical path.

- [ ] **7b.1 Check the HAT.** Read the crystal on the board: it should say **16.000** (MHz). If it says 8.000 or 12.000, add `OSC=8000000` (or `12000000`) in front of every `can_up.sh` command below. Make sure it is the **MCP2515** board.
- [ ] **7b.2 Fit the HAT** on the Pi 4's 40-pin header **with the power off**. Set the **120 Ω termination ON for both channels** (switch or jumper marked 120R / "Term").
- [ ] **7b.3 Build and copy** (laptop): `sh tools/pi/deploy.sh` as in Part 4. This is the first `qcc` build of `capture_mcp2515.c` and `capture_qnxcan.c`: save the output, `make 2>&1 | tee results/qnx_build_can.txt`. If one of them fails to compile, post the first error; the rest of PrivGate does not depend on them.
- [ ] **7b.4 Nothing else on SPI0** (Pi, root): `pidin | grep -i -E "spi|can"`. If a CAN or SPI driver shows up, stop it with `slay <name>`. privgw talks to the chips itself.
- [ ] **7b.5 Gate C0: do both chips answer?**
  ```sh
  MODE=check sh tools/pi/can_up.sh
  ```
  Pass = two lines like `[mcp2515] SPI0 CE0: 500000 bit/s from 16000000 Hz (CNF 0x00 0xAC 0x03, sample point 75%) ... LISTEN-ONLY (passive)`, one for CE0 and one for CE1.
  `no MCP2515 answers on SPI0` = HAT not seated, or another driver owns SPI0 (7b.4). `is not the Pi 4's Cortex-A72` = wrong board; if you are sure it is a Pi 4, post the line in the chat (the check can be skipped with `PRIVGW_MCP2515_ANY_BOARD=1`).
- [ ] **7b.6 Wire the self-test:** CAN0 **H** to CAN1 **H**, CAN0 **L** to CAN1 **L** (never H to L). Both terminations ON.
- [ ] **7b.7 Gate C1: self-test** (Pi, root). CAN1 plays the bench bus (`tests/datasets/can_bench.slcan`: GNSS, driver card, OBD-II and UDS VIN, seed/key, J1939) into CAN0 at 200 frames/s; CAN0 captures and masks.
  ```sh
  MODE=selftest sh tools/pi/can_up.sh
  cat /dev/privgw_can/stats        # "link":"can", frames and isotp_msgs go up
  ```
  Open `http://10.0.0.1:8089` on the laptop: the **CAN bus** card (ids seen, diagnostics, J1939, wiped) replaces the model card; the tape shows the stored frames as hex with `*` where a VIN or driver card was. Switch the policy to **strict**: "unknown id" under Wiped starts counting (id 0x1A0, which has no rule).
- [ ] **7b.8 AT-12 leak check.** After 2 minutes: `sh tools/pi/can_down.sh` on the Pi, then on the laptop:
  ```sh
  mkdir -p results/at12 && scp -r qnxuser@10.0.0.1:~/privgw/out_can results/at12/
  python3 tools/check_leaks.py --manifest tests/datasets/can_bench.jsonl --policy standard results/at12/out_can
  wireshark results/at12/out_can/*.pcap      # CAN frames; Decode As ISO-TP / UDS for 0x7E0/0x7E8
  ```
  Pass = `RESULT: PASS (0 leaked canaries, ...)`. Save the output as `results/at12/check_leaks.txt` and a Wireshark screenshot. Copy the `[mcp2515]` lines from `results/run_can/privgw-sup.log` too.
- [ ] **7b.9 Optional, desk bus with the laptop's USB-CAN adapter** (closer to a real car: the capture chip stays listen-only). Remove the self-test wires. Connect the adapter's H and L to **both** CAN0 and CAN1 (one pair of wires, three devices); termination ON at CAN0 and on the adapter (or CAN1), so the bus has 2 × 120 Ω. Then:
  ```sh
  MODE=desk sh tools/pi/can_up.sh                                        # Pi: CAN0 listen-only, CAN1 only ACKs
  python3 tools/can_sim.py --slcan /dev/ttyACM0 --duration 120 --rate 300 --manifest can_desk.jsonl   # laptop
  ```
  Then copy `out_can/` and run `check_leaks.py --manifest can_desk.jsonl` as in 7b.8.
- [ ] **7b.10 Optional, proof that the Pi never transmits.** Same wiring as 7b.9 but `MODE=passive` (CAN1 off). Now nobody ACKs the adapter's frames: the adapter reports errors / bus-off and the Pi captures **nothing**. That is the expected result: it shows that CAN0 sends no ACK and no error frames. Note it in `results/at12/`.

## Part 8: Evidence in the repo (Sunday morning)

- [ ] **8.1** Fill `docs/VALIDATION.md` with your real numbers (every "pending" cell). If a test failed, write what failed and how you fixed it. That honesty scores points.
- [ ] **8.2** Update the "Headline results" in `README.md` with the three real numbers: leaked canaries (0), kill-test recoveries (20/20), latency p99 under load.
- [ ] **8.3** Put 2–3 screenshots in `docs/images/` (dashboard, Wireshark before/after) and record a short GIF of the dashboard for the README (e.g. with **Peek**: `sudo apt install peek`).
- [ ] **8.4** Record the AT-6 kill test as its own short screen recording (judges may want it slower than the video).
- [ ] **8.5** If Part 7b ran: fill the AT-12 row in `docs/VALIDATION.md` (Pi 4 column), add a photo of the Pi 4 + CAN HAT and the Wireshark screenshot to `docs/images/`.

## Part 9: The video (under 3:00) 

Script and shot list: [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md). Rules: public on YouTube, **under 3:00**, shows the **Pi running it**, captions for every number, no music or logos you have no rights to.

- [ ] **9.1** Install a recorder: `sudo apt install obs-studio` (screen) and use a phone on a stand for the Pi shots (show the cable and the Pi's own screen).
- [ ] **9.2** Do one rehearsal run of Part 6 so nothing surprises you on camera.
- [ ] **9.3** Record: problem (10 s) → live dashboard (first 20 s!) → kill test → policy switch → AI catch → results → QNX features table → close. If Part 7b passed, add a 10–15 s CAN shot: the Pi 4 with the HAT, the CAN card on `:8089`, a VIN frame stored as `*` ("the same gateway on the CAN bus, listen-only").
- [ ] **9.4** Edit (Kdenlive or Shotcut, both free), add captions (YouTube's subtitle editor is fine), export 1080p.
- [ ] **9.5** Upload to YouTube as **Public**, check it plays logged out, copy the link.

## Part 10: GitHub and Devpost 

- [x] **10.1 Repo exists**: https://github.com/patnana-tarun/PrivGate (public, `main`, created 8 Dec 2026). Before each push: `git status` shows no `build/`, `.venv/`, `data_ext/`, `pi_out/` or big pcaps.
- [x] **10.2 GitHub settings** (done from the command line on 9 Dec): description, 20 topics, licence (MIT) detected in the **About** box, Actions green.
  - [ ] **Social preview (web only):** Settings → General → Social preview → upload `docs/images/social-preview.png`. GitHub has no API for this.
- [ ] **10.2b QNX build evidence (required by the rules: the repo must show it genuinely builds for QNX 8.0).** On the laptop with the SDP, after a clean `make`:
  ```sh
  mkdir -p results/qnx
  { qcc -V 2>&1; echo; make clean; make 2>&1; echo; file build/privgw build/privgw-sup build/privgw-web; } | tee results/qnx/build.txt
  ```
  On the Pi (root): `{ uname -a; pidin info; ls -l /dev/privgw; cat /dev/privgw/stats; } | tee results/qnx/pi_run.txt`. Commit both, then update the **Honest status** note at the top of the README (what now compiles and runs on QNX, what is still pending).
- [ ] **10.3 Tag the submission:** `git tag v1.0-hackathon && git push origin v1.0-hackathon`. After the deadline, work only on another branch.
- [ ] **10.4 Devpost form** : paste the text from [DEVPOST.md](DEVPOST.md) (it follows the required outline), pick **Automotive & Mobility**, add the "Built with" tags, the YouTube link, the repo link, the architecture image as the **thumbnail** (not a terminal screenshot), and the codelab link if finished.
- [ ] **10.5 Submit** by **6 pm IST on 15 Dec**. Open the project page logged out and check it shows everything.

## Part 11: Final checklist (Tue 15 Dec)

- [ ] Repo public; LICENSE in the GitHub About box
- [ ] `results/qnx/build.txt` and `results/qnx/pi_run.txt` committed (10.2b); README "Honest status" note updated
- [ ] README "submission at a glance" table still true (QNX version, Pi model or QEMU, toolchain)
- [ ] Devpost text: "What we built during the hackathon" (the base project existed before 2 Nov) and "Build and run" sections filled in
- [ ] Team table in the README: replace the three `<name>` placeholders
- [ ] Builds from the README on a clean machine (AT-10)
- [ ] README names QNX 8.0, the Pi model (or QEMU) and the `qcc` toolchain
- [ ] Devpost text explains the QNX connection (the "Where QNX is used" table)
- [ ] Category: Automotive & Mobility
- [ ] Video < 3:00, public, shows the Pi, captions, no unlicensed music or logos
- [ ] All 3 members on the Devpost team
- [ ] `results/` and `docs/VALIDATION.md` contain only real numbers
- [ ] CAN: AT-12 row says what really ran on the Pi 4 (or still says pending)
- [ ] No real secrets or personal data anywhere (`git grep -n -i "password"` and look: only fake test values)
- [ ] Tag `v1.0-hackathon` pushed
- [ ] Submitted; share the link for community voting (15–29 Jan)

---

## When something goes wrong

| Problem | Fix |
| --- | --- |
| `qcc: command not found` | `source ~/qnx800/qnxsdp-env.sh` (step 2.2) |
| `make` fails in QNX-only code | Send the first error line to the team; it was written without the SDP and may need a small fix |
| `ssh` asks for a password every time | Normal. Optional: `ssh-copy-id qnxuser@10.0.0.1` |
| `privgw: cannot open /dev/bpf` / `Permission denied` | Run it as root (`su`, password `root`) |
| `resmgr_attach` failed / no `/dev/privgw` | Run `privgw` as root. It keeps running without the files; the dashboard will then say "gateway not running" |
| Simulator says `connection refused` | `bench_sink` is not running on the Pi (step 6.1), or wrong IP |
| Dashboard RAW panel says "simulator not reachable" | The simulator is not running on the laptop, or the laptop firewall blocks port 8090: `sudo ufw allow 8090/tcp` |
| Dashboard does not load | `privgw-web` not running, or bound to another address: use `-b 10.0.0.1` and open `http://10.0.0.1:8088` |
| Pi 5: no packets captured | Wrong interface name: check `ifconfig` (step 3.6) |
| Real-time priority warning on Linux | Normal on the laptop. On the Pi, run as root |
| `check_leaks.py` finds a leak | Good catch! Keep the manifest + pcap, add it as a test, fix or list it under Limits |
| CAN: `no MCP2515 answers on SPI0` | HAT not fully on the header, power off and reseat; another driver on SPI0 (7b.4); wrong board |
| CAN: `is not a Raspberry Pi 4` / `is not the Pi 4's Cortex-A72` | The HAT backend is Pi 4 only. Sure it is a Pi 4? Post the line; `PRIVGW_MCP2515_ANY_BOARD=1` skips the check |
| CAN: self-test runs but `frames` stays 0 | H and L swapped, or a wire loose; termination off; crystal not 16 MHz (7b.1, use `OSC=`) |
| CAN: `drops` go up | The chip has only 2 receive buffers. Lower the rate (`TXRATE=100` or `--rate 100`) or speed up SPI: `SPI_DIV=32` |
| CAN desk bus: nothing arrives | `MODE=desk` (not `passive`) so CAN1 ACKs; same bit rate on both sides (`--bitrate 500000`); 2 × 120 Ω on the bus |

## No Pi at hand? (laptop-only demo)

Everything except the QNX-specific parts runs on Linux:

```sh
make host
build/host/bench_sink -b 127.0.0.1 &                                   # terminal 1: the sink
sudo build/host/privgw -i lo -o /tmp/pg_out --state-dir /tmp/privgw    # terminal 2: live capture on loopback (needs root)
build/host/privgw-web -p 8088 -b 127.0.0.1 --dev /tmp/privgw --raw-url http://127.0.0.1:8090/raw   # terminal 3
python3 tools/vehicle_sim.py --target 127.0.0.1 --rate 20 --duration 120 --manifest local.jsonl   # terminal 4
```
Open `http://127.0.0.1:8088`. Replay mode needs no root at all: `build/host/privgw -r tests/datasets/canary_splits.pcap -o /tmp/pg_out`.
Just want to see the dashboard? `python3 privgw_web/mock_state.py` + `build/host/privgw-web` (fake numbers, marked "UI MOCK"; add `--can` for the CAN card).

CAN without any hardware: `make host-test-can`, or a virtual bus:
```sh
sudo sh tools/can_linux_up.sh vcan                                     # once: vcan0
build/host/privgw --can vcan0 -o /tmp/pg_can --state-dir /tmp/privgw_can &
build/host/privgw-web -p 8089 -b 127.0.0.1 --dev /tmp/privgw_can &
python3 tools/can_sim.py --iface vcan0 --duration 120 --rate 300 --manifest can_local.jsonl
python3 tools/check_leaks.py --manifest can_local.jsonl /tmp/pg_can
```

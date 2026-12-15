# PrivGate runbook: run the Pi demo from scratch

[Back to the documentation index](README.md)

This page is for a person at the bench with the laptop, the Raspberry Pi and one Ethernet cable, when everything is switched off. It starts the gateway, sends traffic, shows where the data goes and shuts everything down again. Every command was run on a Pi 4 with the QNX 8.0 Quick Start image (Dec 2026).

Doing it for the first time? Start with [section 0](#0-first-time-setup): flashing the card, installing the QNX SDP and the free licence. No Pi at hand? [Section 9](#9-no-pi-at-hand-laptop-only) runs everything except the QNX-specific parts on a Linux laptop.

## What runs where

```text
Laptop 10.0.0.2                                   Raspberry Pi 10.0.0.1, QNX 8.0
tools/vehicle_sim.py  -- MQTT 1883, HTTP 8080,   bench_sink   accepts the traffic
  fake fleet traffic     UDP 5555 ------------->  privgw       captures genet0, masks, writes clean pcaps
  GET /raw on :8090                               privgw-sup   restarts privgw if it dies or hangs
       |                                          privgw-web   dashboard on :8088
       v                                               |
browser: http://10.0.0.1:8088  <-----------------------+
  left column (raw) comes straight from the laptop; right column (masked) and all numbers from the Pi
```

Raw data is never written on the Pi. Only masked frames reach `/data/privgw/`.

| Item | Value |
| --- | --- |
| Pi address / laptop address | `10.0.0.1` / `10.0.0.2` (direct cable, `/24`) |
| Pi login | `qnxuser` / `qnxuser`; root with `su`, password `root` (the published defaults of the QNX Quick Start image: change them if the Pi is ever on a shared network) |
| Pi interface | Pi 4 `genet0` (the scripts detect it) |
| Code on the laptop | `~/PrivGate` (QNX SDP in `~/qnx800`, Python venv in `~/PrivGate/.venv`) |
| Code on the Pi | `~qnxuser/privgw` (copied by `tools/pi/deploy.sh`) |
| Clean pcaps on the Pi | `/data/privgw/` |

## 0. First-time setup

Once per laptop and per Pi. Skip it if `qcc --version` works on the laptop and the Pi answers `ping 10.0.0.1`.

### 0.1 Laptop (Ubuntu)

```sh
sudo apt update
sudo apt install -y build-essential git openssh-client wireshark python3 python3-venv curl
```

1. Get a free myQNX account and a **non-commercial** QNX SDP 8.0 licence ([batch guide 02, step 3](batch/02_laptop_setup.md)). The licence can take up to an hour to appear.
2. Install the SDP with the QNX Software Center into `~/qnx800` ([batch guide 02, steps 4 to 6](batch/02_laptop_setup.md)), then add `source ~/qnx800/qnxsdp-env.sh` to the end of `~/.bashrc`. `qcc --version` must print a version.
3. Only to retrain the model or make plots: `python3 -m venv .venv && .venv/bin/pip install scikit-learn numpy matplotlib m2cgen`.
4. `make host-test` (no QNX needed) must end with `[host-test] ALL TEST TARGETS PASSED`, then `make` builds the QNX programs into `build/` (`file build/privgw` says `ARM aarch64`).

### 0.2 Raspberry Pi 4

You need a Raspberry Pi 4 (2, 4 or 8 GB), a microSD card of 16 GB or more (the image is about 12.5 GB), the official 5.1 V / 3 A USB-C supply, one Ethernet cable and a card reader. A monitor (micro-HDMI) and a USB keyboard help the first time.

1. Take the Pi 4 image from your SDP install (`~/qnx800/images/…/rpi4/`) or the QNX Quick Start Target Image for the Pi 4.
2. Flash it with Raspberry Pi Imager → **Use custom** ([batch guide 05, step 1](batch/05_raspberry_pi_setup.md)).
3. Fixed addresses: Pi `10.0.0.1`, laptop `10.0.0.2` ([batch guide 05, steps 2 and 3](batch/05_raspberry_pi_setup.md)).
4. Boot and log in as `qnxuser` / `qnxuser`. `ifconfig -l` lists the interfaces; on the Pi 4 the Ethernet port is `genet0`.
5. From the laptop: `ping -c 3 10.0.0.1`, then `ssh qnxuser@10.0.0.1`.
6. As root on the Pi (`su`, password `root`): `ls -l /dev/bpf*` must list the capture device.
7. From the laptop: `sh tools/pi/deploy.sh` builds and copies everything to `~qnxuser/privgw`. On the Pi, `sh tools/pi/pi_check.sh` must end with `0 FAIL`.

## 1. Start (every session)

### 1.1 Laptop: cable and link

```sh
ip -br addr show enp12s0      # must show 10.0.0.2/24 (set once with nmcli, it persists)
ping -c 3 10.0.0.1            # after the Pi has booted (about 1 minute)
```

If the laptop has no `10.0.0.2`:

```sh
sudo nmcli connection modify "Wired connection 1" ipv4.method manual ipv4.addresses 10.0.0.2/24 ipv4.gateway "" ipv4.dns ""
sudo nmcli connection up "Wired connection 1"
```

### 1.2 Pi: set the clock

The Pi has no clock battery: after every boot it says 1 Jan 1970, and the pcap file names and timestamps are wrong. The Pi's `date` is BusyBox. Print the time on the laptop, then set it on the Pi as root:

```sh
date -u '+%Y-%m-%d %H:%M:%S'           # laptop, e.g. 2026-12-14 09:30:00
```

```sh
ssh qnxuser@10.0.0.1
su                                     # password: root
date -u -s "2026-12-14 09:30:00"       # the time the laptop printed
date
```

`date -s 20261213120000` and `date 202612131200` do not work on this image (BusyBox reads the short form as `MMDDhhmm`).

### 1.3 Pi: check and start the gateway

Still as root on the Pi:

```sh
cd ~qnxuser/privgw
sh tools/pi/pi_check.sh                         # must end with "0 FAIL"
OUTDIR=/data/privgw sh tools/pi/demo_up.sh      # policy standard
```

It ends with `demo_up: running.` Options (put them in front of the command):

| Variable | Default | Meaning |
| --- | --- | --- |
| `POLICY` | `standard` | `lenient`, `standard` or `strict` at start |
| `OUTDIR` | `~qnxuser/privgw/out` | where the clean pcaps go; use `/data/privgw` |
| `WEB_PORT` | `8088` | dashboard port |
| `IGNORE_PORTS` | `22,$WEB_PORT` | ports never stored (SSH and the dashboard); `none` stores everything |
| `SIZE` / `KEEP` | `8M` / `10` | rotate pcaps at 8 MB, keep the newest 10 |

### 1.4 Laptop: send traffic and open the dashboard

```sh
cd ~/PrivGate && . .venv/bin/activate
python3 tools/vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 600 --manifest demo.jsonl
```

Open **http://10.0.0.1:8088**. Left: each message as sent, personal values in yellow. Right: the same message as stored, masked values as black bars. The band at the top is the live leak check.

`--manifest demo.jsonl` writes the list of planted secrets; keep it for the leak check in 3.2.

## 2. Check that it works

On the laptop (no root needed):

```sh
ssh qnxuser@10.0.0.1 cat /dev/privgw/stats     # JSON counters
```

| Field | Healthy |
| --- | --- |
| `pkts` | grows while the simulator runs |
| `masked_total` and `masked.*` | grow; `vin`, `gps`, `token` are not 0 while the simulator runs |
| `drops_bpf`, `drops_ring`, `write_errors` | 0 at 20 msg/s |
| `ignored` | grows (SSH and dashboard traffic, not stored) |
| `policy` | the policy you chose |
| `restarts` | 0 unless you killed it |

## 3. Where the data is and how to get it

| What | Where | Kept |
| --- | --- | --- |
| Clean (masked) captures | Pi `/data/privgw/privgw-YYYYMMDD-HHMMSS-NNNN.pcap` (`.pcap.part` while being written) | on the SD card; newest 10 files of 8 MB |
| Saved policy | Pi `/data/privgw/.privgw-policy` | used when the supervisor restarts privgw |
| Live state | Pi `/dev/privgw/stats`, `recent` (last 20 masked messages), `policy`, `clean` (live pcap stream) | in memory, while privgw runs |
| Logs | Pi `~qnxuser/privgw/results/run/`: `privgw-sup.log`, `restarts.csv`, `privgw-web.log`, `bench_sink.log` | on the SD card |
| Setup facts | Pi `~qnxuser/privgw/results/env.txt` (from `pi_check.sh`) | on the SD card |
| Raw data | only in the simulator on the laptop (and `demo.jsonl` lists the planted secrets) | never on the Pi |

### 3.1 Copy and open

```sh
mkdir -p ~/privgw_pcaps
scp -o MACs=hmac-sha2-256 'qnxuser@10.0.0.1:/data/privgw/privgw-*' ~/privgw_pcaps/
wireshark ~/privgw_pcaps/*.pcap

ssh qnxuser@10.0.0.1 cat /dev/privgw/clean | wireshark -k -i -     # live, clean frames only
ssh qnxuser@10.0.0.1 cat /dev/privgw/recent                        # last 20 masked messages
ssh qnxuser@10.0.0.1 'tail ~/privgw/results/run/privgw-sup.log; cat ~/privgw/results/run/restarts.csv'
```

### 3.2 Leak check

```sh
cd ~/PrivGate && . .venv/bin/activate
python3 tools/check_leaks.py --policy standard --manifest demo.jsonl ~/privgw_pcaps/*
```

Use the policy that was active for the whole run. Reading the result:

- A leak with `at_position: leaked` is real: the secret is stored at its own place.
- Short GPS strings (`51.90`, `7.519`) found only inside timestamps (`...T18:30:37.519Z`) are coincidences, not leaks. Check them with the `--json` report.
- A decoy "changed" with `expected 1, found 0` was not stored (for example during a restart), not altered.
- Mixed policies in one run (switched from the dashboard) cannot be judged by one `--policy`. For an acceptance run, keep one policy from start to end.

## 4. Change the policy

- Dashboard: the Lenient / Standard / Strict buttons (privgw-web runs as root).
- Pi as root: `echo strict > /dev/privgw/policy`.
- At start: `POLICY=strict OUTDIR=/data/privgw sh tools/pi/demo_up.sh`.

Every change is saved to `/data/privgw/.privgw-policy`. If privgw crashes, the supervisor restarts it with the saved policy (it logs `restart N: restored policy ...`). A fresh `demo_up.sh` uses `POLICY` instead.

| Policy | VIN | GPS | Model | TLS payloads |
| --- | --- | --- | --- | --- |
| lenient | maker code kept | 3 decimals | flags only | kept |
| standard | maker code kept | 2 decimals | masks at score >= 0.50 | kept |
| strict | all 17 masked | all digits masked | masks at score >= 0.30 | wiped |

Passwords, tokens, e-mails, phones, cards and ids are masked by every policy.

## 5. After changing the code

On the laptop:

```sh
cd ~/PrivGate
make host-test                                   # laptop tests, no QNX needed
source ~/qnx800/qnxsdp-env.sh
make                                             # build/privgw etc. for aarch64le
sh tools/pi/deploy.sh                            # copies to ~qnxuser/privgw (works while the demo runs)
```

Then restart the demo on the Pi (as root) so the new binaries run:

```sh
cd ~qnxuser/privgw && sh tools/pi/demo_down.sh && OUTDIR=/data/privgw sh tools/pi/demo_up.sh
```

## 6. Stop and power off

```sh
# Pi, as root
sh ~qnxuser/privgw/tools/pi/demo_down.sh     # stops web, supervisor + gateway, sink; closes the open pcap
shutdown -S system                           # power off; plain "shutdown" REBOOTS on this image
```

On the laptop, stop the simulator with Ctrl-C. Give the Pi about 10 seconds after `shutdown -S system` before pulling the power.

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `ping 10.0.0.1` fails | laptop port has no `10.0.0.2`, cable, or Pi not booted | 1.1; on the Pi `ifconfig genet0` must show `10.0.0.1` |
| `ssh` asks for a password every time | no key on the Pi | `ssh-copy-id qnxuser@10.0.0.1` once |
| SSH error about MAC (Windows) | OpenSSH default | `ssh -o MACs=hmac-sha2-256 ...` |
| Dates say 1970 or the wrong day | clock not set after boot | 1.2 |
| `date: invalid date` | GNU-style form | `date -u -s "YYYY-MM-DD hh:mm:ss"` |
| `demo_up: run as root` | not root | `su` first |
| `demo_up: already running` | old instance | `sh tools/pi/demo_down.sh`, then start again |
| `pkts` stays 0 | build from before 13 Dec 2026 (no BPF filter) or wrong interface | `deploy.sh` the current build; `pi_check.sh` shows the interface |
| `[bpf] malformed record (hdrlen 26 ...)` in `privgw-sup.log` | old build | same as above |
| `deploy: scp failed` / `dest open "...": Failure` | old deploy.sh while privgw runs | current `deploy.sh` copies as `NAME.new` and renames |
| Dashboard: "Simulator not reachable" | simulator not running on the laptop | 1.4 (the right side still works) |
| Dashboard: "Gateway down" | privgw not running | `demo_up.sh`; read `results/run/privgw-sup.log` |
| Supervisor log: `stage pg-writer is stuck`, `hang` restarts | the Pi was flooded (or, before 13 Dec, the Wireshark feedback loop) | lower the rate; `drops_ring` counts frames dropped at the ring |
| `/dev/privgw/policy: Permission denied` | writing as `qnxuser` | as root (by design) |
| CAN: `no MCP2515 answers on SPI0` | HAT not seated, or another driver owns SPI0 | power off and reseat the HAT; 8.1 step 4 |
| CAN: `is not the Pi 4's Cortex-A72` | the HAT backend runs on the Pi 4 only | if it really is a Pi 4, `PRIVGW_MCP2515_ANY_BOARD=1` skips the check |
| CAN: self-test runs but `frames` stays 0 | H and L swapped, loose wire, termination off, or not a 16 MHz crystal | 8.1 steps 1, 2 and 5 (`OSC=`) |
| CAN: `drops` go up | the MCP2515 has only 2 receive buffers | lower the rate (`TXRATE=100`) or speed up SPI (`SPI_DIV=32`) |
| CAN desk bus: nothing arrives | CAN1 not ACKing, bit rate mismatch, or no termination | `MODE=desk`, same `--bitrate` on both sides, 2 × 120 Ω on the bus |

## 8. CAN bus on the Pi 4

Optional. The CAN path is tested on the laptop (`make host-test-can`); on the Pi it needs a **Waveshare 2-CH CAN HAT, MCP2515 version** (not the CAN FD HAT with the MCP2518FD): CAN0 on CE0, CAN1 on CE1, 16 MHz crystal. privgw drives the chips itself through the Pi 4's SPI0 registers, so it runs on the **Pi 4 only**, and CAN0 stays in listen-only mode: it never transmits on the bus.

### 8.1 Self-test (AT-12)

1. Check the crystal on the HAT reads **16.000**. For 8 or 12 MHz put `OSC=8000000` (or `12000000`) in front of every `can_up.sh` command.
2. With the power off, fit the HAT and switch the **120 Ω termination on** for both channels.
3. Build and copy as usual: `sh tools/pi/deploy.sh`.
4. On the Pi, as root, make sure nothing else uses SPI0: `pidin | grep -i -E "spi|can"`; stop anything listed with `slay <name>`.
5. Both chips must answer: `MODE=check sh tools/pi/can_up.sh` prints one `[mcp2515] SPI0 CE0 ...` and one `CE1` line, each ending in `LISTEN-ONLY (passive)`.
6. Wire CAN0 **H** to CAN1 **H** and CAN0 **L** to CAN1 **L** (never H to L).
7. Run the self-test. CAN1 plays the bench bus (`tests/datasets/can_bench.slcan`: GNSS, driver card, OBD-II and UDS VIN, seed/key, J1939) into CAN0 at 200 frames/s, and CAN0 captures and masks:
   ```sh
   MODE=selftest sh tools/pi/can_up.sh
   cat /dev/privgw_can/stats        # "link":"can"; frames and isotp_msgs go up
   ```
   The dashboard at `http://10.0.0.1:8089` shows the CAN card; stored frames show `*` where a VIN or driver card was. Under **strict**, "unknown id" counts id `0x1A0`, which has no rule.
8. After 2 minutes, `sh tools/pi/can_down.sh` on the Pi, then on the laptop:
   ```sh
   mkdir -p results/at12 && scp -r qnxuser@10.0.0.1:~/privgw/out_can results/at12/
   python3 tools/check_leaks.py --manifest tests/datasets/can_bench.jsonl --policy standard results/at12/out_can
   wireshark results/at12/out_can/*.pcap      # Decode As ISO-TP / UDS for 0x7E0 / 0x7E8
   ```
   Pass = `RESULT: PASS (0 leaked canaries, ...)`.

### 8.2 Desk bus with a USB-CAN adapter

Closer to a real car. Remove the self-test wires and connect a USB-CAN adapter with **slcan** firmware (CANable or any Lawicel adapter) to both CAN0 and CAN1, with 2 × 120 Ω on the bus:

```sh
MODE=desk sh tools/pi/can_up.sh                                        # Pi: CAN0 listen-only, CAN1 only ACKs
python3 tools/can_sim.py --slcan /dev/ttyACM0 --duration 120 --rate 300 --manifest can_desk.jsonl   # laptop
```

Then copy `out_can/` and run `check_leaks.py --manifest can_desk.jsonl` as in 8.1. With `MODE=passive` (CAN1 off) nobody ACKs the adapter, the adapter reports errors and the Pi captures nothing: that shows CAN0 sends neither ACKs nor error frames.

## 9. No Pi at hand (laptop only)

Everything except the QNX-specific parts runs on Linux:

```sh
make host
build/host/bench_sink -b 127.0.0.1 &                                   # terminal 1: the sink
sudo build/host/privgw -i lo -o /tmp/pg_out --state-dir /tmp/privgw    # terminal 2: live capture on loopback (root)
build/host/privgw-web -p 8088 -b 127.0.0.1 --dev /tmp/privgw --raw-url http://127.0.0.1:8090/raw   # terminal 3
python3 tools/vehicle_sim.py --target 127.0.0.1 --rate 20 --duration 120 --manifest local.jsonl   # terminal 4
```

Open `http://127.0.0.1:8088`. Replay needs no root at all: `build/host/privgw -r tests/datasets/canary_splits.pcap -o /tmp/pg_out`. Dashboard only, with fake numbers marked "UI MOCK": `python3 privgw_web/mock_state.py` and `build/host/privgw-web` (add `--can` for the CAN card).

CAN without hardware, on a virtual bus:

```sh
sudo sh tools/can_linux_up.sh vcan                                     # once: vcan0
build/host/privgw --can vcan0 -o /tmp/pg_can --state-dir /tmp/privgw_can &
build/host/privgw-web -p 8089 -b 127.0.0.1 --dev /tmp/privgw_can &
python3 tools/can_sim.py --iface vcan0 --duration 120 --rate 300 --manifest can_local.jsonl
python3 tools/check_leaks.py --manifest can_local.jsonl /tmp/pg_can
```

## Related pages

- [INTERFACES.md](INTERFACES.md): every flag of `privgw`, `privgw-sup`, `privgw-web` and the JSON formats.
- [ARCHITECTURE.md](ARCHITECTURE.md): threads, ring, fail-closed rules, policies.
- [ML_MODEL.md](ML_MODEL.md): the secret detector behind the "Model catches" card.
- [VALIDATION.md](VALIDATION.md): the acceptance tests and how to run them on the Pi.
- [../privgw_web/README.md](../privgw_web/README.md): everything on the dashboard page.

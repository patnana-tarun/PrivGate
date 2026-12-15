# PrivGate runbook: run the Pi demo from scratch

[Back to the documentation index](README.md)

This page is for a person at the bench with the laptop, the Raspberry Pi and one Ethernet cable, when everything is switched off. It starts the gateway, sends traffic, shows where the data goes and shuts everything down again. Every command was run on a Pi 4 with the QNX 8.0 Quick Start image (Dec 2026).

First-time setup (flashing the card, installing the QNX SDP, the free licence) is in [hackathon/TEAM_TODO.md](hackathon/TEAM_TODO.md). This page assumes it is done.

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

## Related pages

- [INTERFACES.md](INTERFACES.md): every flag of `privgw`, `privgw-sup`, `privgw-web` and the JSON formats.
- [ARCHITECTURE.md](ARCHITECTURE.md): threads, ring, fail-closed rules, policies.
- [ML_MODEL.md](ML_MODEL.md): the secret detector behind the "Model catches" card.
- [VALIDATION.md](VALIDATION.md): the acceptance tests and how to run them on the Pi.
- [../privgw_web/README.md](../privgw_web/README.md): everything on the dashboard page.

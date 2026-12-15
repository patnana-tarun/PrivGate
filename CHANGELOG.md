# Changelog

All notable changes. Dates are 2026. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **CAN bus** (`privgw --can`): capture from the Raspberry Pi 4 with an MCP2515 CAN HAT (own listen-only SPI driver), Linux SocketCAN, slcan USB adapters and the QNX CAN driver; clean pcaps as `LINKTYPE_CAN_SOCKETCAN`.
- CAN masking in `common/pg_can.c`: OBD-II and UDS VIN over ISO-TP (also CAN FD and 29-bit), UDS seed/key, J1939 position, VIN and driver id, per-id rules (`--can-rules`), `strict` wipes unknown ids; broken ISO-TP flows are wiped (fail closed).
- `tools/can_sim.py`, `tools/canlib.py`, CAN datasets, `check_leaks.py` decoded CAN views, `make host-test-can`, CAN libFuzzer target in CI.
- Pi 4 scripts `tools/pi/can_up.sh` / `can_down.sh` (check, self-test, desk bus, passive), `tools/can_linux_up.sh`.
- Dashboard CAN card; `privgw-sup --name` so a CAN gateway runs beside the Ethernet one.
- Architecture diagram with the CAN path; GitHub community files, issue templates, citation file.
- Demo video on YouTube: https://youtu.be/fqCFrf1GM4M. The MP4 is no longer kept in the repository; its captions stay in `docs/hackathon/video/`.
- Demo video v3 (2:59): title card and thumbnail show the team as "Patnana Tarun", each role on one line, and the Amrita Vishwa Vidyapeetham logo; new conclusion card (key results, team, university, link) with a fade to black.
- Demo video v2 (2:55): title card with the team, English voice-over (Kokoro-82M), captions synced to the voice; Wireshark before/after figures in `docs/images/wireshark/`.

### Changed
- Docs reorganised: `docs/hackathon/` (demo video captions) and `docs/batch/` (original batch-mode guides).
- Social preview uses an invented VIN maker code.
- README rewritten for the public release; Pi 4 results (AT-3, AT-6) added to `VALIDATION.md` and the Devpost text; team named in `README.md`, `CITATION.cff` and `LICENSE`.
- Team member name written as "Patnana Tarun" in `README.md` and `LICENSE`; university (Amrita Vishwa Vidyapeetham) added to the README team section and as each author's affiliation in `CITATION.cff`.

### Removed
- Internal team files `docs/hackathon/TEAM_TODO.md`, `VIDEO_SCRIPT.md` and `DEVPOST.md`. Their reusable parts moved to `docs/RUNBOOK.md` (first-time setup, CAN on the Pi 4, laptop-only demo) and `docs/VALIDATION.md` (how to run each acceptance test on the Pi).

### Fixed
- Broken anchors in several READMEs; `deploy.sh` now copies the dashboard fonts folder.
- `tests/test_ignore_restore.sh` failed on machines whose umask is 0002 (its hand-written policy file was group-writable, which the gateway rightly refuses); the test now sets umask 022. The gateway itself was not affected.

## [1.0-hackathon] – planned for 15 Dec

### Added
- `privgw` streaming gateway: live capture (QNX `/dev/bpf`, Linux `AF_PACKET`), replay, ring of 1024 slots, five SCHED_RR threads, rolling clean pcap with crash recovery.
- Rules engine for MQTT 3.1.1, HTTP and JSON with split-value continuation; three policies; on-device secret detector (33-feature logistic regression in C).
- `/dev/privgw` resource manager, `privgw-sup` supervisor with heartbeat pulses, `privgw-web` dashboard.
- Vehicle simulator, canary datasets, leak checker, acceptance-test scripts, CI with sanitizers and fuzzing.

## Base project (before 2 Nov)

The QNX packet sanitizer in batch mode (`pkt_server`, `pkt_client`, `pkt_monitor`), see [docs/batch/BATCH_MODE.md](docs/batch/BATCH_MODE.md).

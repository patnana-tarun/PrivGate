# Kill and hang recovery during the demo video takes, Pi 4, QNX 8.0.0, 14 Dec 2026

Build: `main` at f93952d, cross-compiled with `qcc` and deployed with `tools/pi/deploy.sh`
before the takes (the Pi had been running the 13 Dec build). Pi clock set to UTC first.
Demo started with `sh tools/pi/demo_up.sh` (policy standard); simulator on the laptop:
`vehicle_sim.py --target 10.0.0.1 --rate 20`.

Each take: `kill -9 $(cat results/run/privgw.pid)`, about 10 s later
`kill -USR1 $(cat results/run/privgw.pid)` (the L4 thread stalls for 3 s), then
`tail -n 2 results/run/restarts.csv`. Last column = downtime in ms, as printed on screen.

| Take | `kill -9` (signal) | hang (USR1) |
| --- | --- | --- |
| 1 | 592 ms | 418 ms |
| 2 | 389 ms | 417 ms |
| 3 | 398 ms | 417 ms |
| 4 | 437 ms | 422 ms |
| 5 (used in the video) | 371 ms | 418 ms |

All 10 faults recovered; traffic kept flowing. Range: crash 371–592 ms, hang 417–422 ms.
The 13 Dec build measured 1,150 ms after `kill -9` (results/pi/2026-12-13_step9_demo).

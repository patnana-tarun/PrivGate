# Two fixes verified live on the Pi 4 (QNX 8.0.0), 14 Dec 2026

Build: `main` (f93952d) plus the uncommitted fixes below, cross-compiled with `qcc`,
deployed with `tools/pi/deploy.sh`. Pi clock set to UTC after a reboot.

## Dashboard: no false leaks after switching to a stricter policy
Each `/dev/privgw/recent` item now carries `"policy"` (the policy it was masked
under) and the dashboard judges each stored copy by it. Live test: dashboard open
in headless Chrome, simulator at 20 msg/s, `echo strict > /dev/privgw/policy`
over ssh, leak band sampled every 0.3 s for 27 s after the switch: always `0`,
tape never emptied. Before the fix the band showed non-zero for about 20 s.

## check_leaks: GPS digits inside clock times no longer counted
Fresh run, policy strict from the first frame (`POLICY=strict demo_up.sh`),
`vehicle_sim.py --rate 20 --duration 60`, stored pcap checked on the laptop:
leak_check_strict.txt -> 8,834 canaries, 0 leaked; 50 decoys, 0 changed; PASS.
2 GPS values were found only inside clock times and not counted (the case
that made the 14 Dec strict edge-case run print RESULT: FAIL).

# Step 9 demo session, Pi 4, QNX 8.0.0, 13 Dec 2026

Simulator: `vehicle_sim.py --target 10.0.0.1 --rate 20 --duration 1800 --manifest step9.jsonl`
(started 17:45:31Z laptop time). Pi clock was NOT set: Pi times (01:xx, 2 Sep) run
about 16 h 35 min behind the laptop's UTC.

Policy changes from the dashboard (pi_logs.txt): lenient 01:09:10, standard 01:09:16,
strict 01:09:22, lenient 01:14:54; kill -9 at 01:15:49 restarted privgw at its start
policy (standard).

## Leak check
- All 10 stored files against `lenient` (the loosest policy that was active):
  **0 of 34,183 canaries leaked** (leak_check_all_files_vs_lenient.txt). Every value
  that lenient must mask (VIN serial, tokens, passwords, cards, e-mails, phones, ids,
  GPS beyond 3 decimals) was masked in every file, including the SSH-loop files.
- 32 decoys "changed" = expected 1, found 0: timestamps and request ids sent at about
  17:50:45Z and 17:51:27Z, which are the two gateway outages (kill -9 and the hang
  restart). They were not stored, not altered.
- Checking single files against `standard` / `strict` reports gps_2dec/gps_3dec
  "leaks" with `at_position: not stored`: the canary's own message is not in that
  file, and the same short number (e.g. "51.90") appears elsewhere, mostly in the
  dashboard's HTTP responses (port 8088 -> laptop) that privgw also captures. This
  mixed-policy session cannot settle per-policy results; AT-3 needs one fixed policy
  per run (see the first live run: standard, 0 of 6,319 leaked).

## Findings
1. **privgw captures its own management traffic.** In a normal file 75% of stored
   bytes are the dashboard (port 8088). `ssh ... cat /dev/privgw/clean | wireshark`
   creates a feedback loop: files 0007 and 0009 are 8 MB in under 1 s, 99% port 22,
   and the supervisor restarted privgw as hung (01:16:31, 414 ms downtime).
2. **A restart forgets the policy set at run time.** After kill -9 the gateway came
   back as `standard` (it had been `lenient`). If an operator sets `strict` and
   privgw crashes, it comes back masking less.
3. **Recovery on the Pi:** kill -9 -> 1,150 ms downtime (first heartbeat 797 ms after
   start); hang -> 414 ms. The README's 202 ms figure is from the laptop.

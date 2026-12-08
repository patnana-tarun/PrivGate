# privgw-sup: the PrivGate supervisor

`privgw-sup` starts `privgw`, watches it and restarts it when it exits, crashes
or hangs (FR-13, NFR-4). It is a separate process, so a crash in the gateway
cannot take the supervisor down with it. The supervisor never sees packet data.

```text
privgw-sup [--hb-ms 100] [--miss 3] [--backoff-ms 200] [--max-restarts 0]
           [--log FILE.csv] [--prio 30] [--grace-ms 5000] [--pidfile FILE]
           [--term-ms 3000] [--exit-on-success] [-q]
           -- /path/to/privgw ARGS...
```

| Option | Meaning |
| --- | --- |
| `--hb-ms` / `--miss` | Heartbeat period, and how many periods in a row may pass without a beat before the gateway counts as hung (default 3 × 100 ms) |
| `--grace-ms` | Time a new gateway gets to send its first beat (start-up) |
| `--backoff-ms` | Wait before restarting. The wait doubles, up to 5 s, while the gateway keeps dying before its first beat, and goes back to the base value after a healthy start |
| `--max-restarts` | Give up after N restarts (0 = never). Exit status 1 |
| `--log` | CSV restart log (a header is added to a new file). Rows also go to stdout |
| `--prio` | SCHED_RR priority of the supervisor (default 30, above every gateway thread) |
| `--pidfile` | Write the current gateway pid here on every start (used by the AT-6/AT-9 scripts) |
| `--term-ms` | On SIGTERM/SIGINT the gateway gets SIGTERM and this much time before SIGKILL |
| `--exit-on-success` | If the gateway exits with status 0 (e.g. `--duration`), stop instead of restarting |

## The restart log

```text
time_iso,restart_no,reason,exit_status,downtime_ms
2026-12-12T10:15:02.114Z,1,signal,9,212
2026-12-12T10:15:07.530Z,2,hang,9,515
```

| Column | Meaning |
| --- | --- |
| `time_iso` | When the supervisor detected the failure (UTC) |
| `restart_no` | 1, 2, ... (also passed to the gateway as `PRIVGW_RESTARTS`, shown as `restarts` in `/dev/privgw/stats`) |
| `reason` | `exit` (the gateway exited), `signal` (it was killed, e.g. `kill -9` or a segfault), `hang` (heartbeats stopped, so the supervisor sent SIGKILL) |
| `exit_status` | The exit code for `exit`, the signal number for `signal`, 9 for `hang` |
| `downtime_ms` | From detection to the **first heartbeat** of the restarted gateway, so it covers the backoff, the start-up and the gateway's own initialisation. It is -1 if the new gateway never sent a beat |

A row is written when the restarted gateway sends its first beat, because
only then is the downtime known.

## How the heartbeat works

The gateway calls `pg_hb_beat()` every 100 ms from its main loop, **only
while all pipeline threads are making progress**. A gateway that is alive
but stuck (deadlock, endless loop, `kill -STOP`) therefore stops beating, and
the supervisor treats it as hung.

On QNX each beat is a **pulse**: a small, non-blocking kernel message. The
gateway never waits for the supervisor, so a slow supervisor cannot slow the
gateway down.

```text
 privgw-sup (prio 30)                 kernel                      privgw
 ───────────────────                 ──────                      ──────
 name_attach("privgw_sup")  ──────►  /dev/name/local/privgw_sup
 timer_create(SIGEV_PULSE, 100 ms)
 posix_spawnp(privgw, env PRIVGW_SUP=1, PRIVGW_RESTARTS=n) ─────► starts
                                                      name_open("privgw_sup")
 MsgReceive ◄── _IO_CONNECT ◄──────────────────────────────────────┘
 MsgReply(EOK) ───────────────────────────────────────────────────►  coid
                                                   every 100 ms, if healthy:
 MsgReceive ◄── pulse HB (code MINAVAIL+7, value=seq) ◄── MsgSendPulse(coid,…)
 MsgReceive ◄── timer pulse (every 100 ms)
   └─ waitpid(WNOHANG): exited?          -> reason exit / signal
   └─ no beat in this period: missed++   -> 3 in a row: SIGKILL, reason hang
 SIGCHLD ── interrupts MsgReceive (EINTR) -> waitpid at once
 MsgReceive ◄── _PULSE_CODE_DISCONNECT (gateway gone) -> ConnectDetach(scoid)
 backoff, drain old pulses, posix_spawnp(... PRIVGW_RESTARTS=n+1)
 MsgReceive ◄── first HB pulse of the new gateway -> CSV row with downtime_ms
```

On Linux (development and CI) the same logic runs with a socket pair instead
of pulses: the supervisor puts one end in `PRIVGW_HB_FD`, the gateway writes
one byte per beat (`send(MSG_NOSIGNAL | MSG_DONTWAIT)`), and the supervisor
`poll()`s its end with a timeout. Every gateway gets a fresh pair, so bytes
left behind by a dead gateway can never count as beats of the new one. On
QNX, pulses still queued from a dead gateway are drained before the respawn
for the same reason.

The gateway side is `pkt_gateway/src/heartbeat_client.c`; the constants both
sides share are in `privgw_sup/src/privgw_hb.h`. If `PRIVGW_SUP` is not set,
the gateway runs on its own and the heartbeat calls do nothing.

### Priorities

The supervisor runs at SCHED_RR 30, above capture (21), the pipeline (20), the
resource manager (15), the writer (12) and the dashboard (10), so a gateway
that spins at high priority cannot starve its own watchdog. On QNX,
priorities up to 63 need no special privilege (NFR-6). The gateway is started
with the scheduling the supervisor had *before* it raised its own priority,
and `privgw` then sets its thread priorities itself. On Linux, SCHED_RR needs
root; without it the supervisor prints a warning and keeps working.

### Stopping

SIGTERM or SIGINT to `privgw-sup`: SIGTERM (and SIGCONT, in case it is
stopped) goes to the gateway, which gets `--term-ms` to exit cleanly (close
the current pcap), then SIGKILL. The supervisor exits with status 0.

## Running it on the Pi

```sh
su                                   # resmgr_attach and name_attach need root
/tmp/privgw-sup --log /data/privgw/restarts.csv --pidfile /tmp/privgw.pid -- \
    /tmp/privgw -i genet0 -o /data/privgw -s 8M -k 10 --policy standard
```

## Fault test (AT-6)

```sh
sh tools/at6_fault_test.sh                    # 10 x kill -9, 10 x kill -STOP
PRIVGW=build/fake_gw PRIVGW_ARGS= sh tools/at6_fault_test.sh   # rehearsal
```

The script starts the gateway under the supervisor, injects each fault,
waits for the restart row in the log and prints a pass table (also saved in
`results/fault/at6_table.txt`). It passes when all 20 faults are recovered
within `RECOVERY_MAX_MS` (2000 ms). The header of the script also explains
the optional ring-flood and disk-full tests. By hand:

```sh
kill -9 $(cat /tmp/privgw.pid)        # restart, reason signal
kill -STOP $(cat /tmp/privgw.pid)     # ~0.3-0.4 s later SIGKILL, reason hang
cat /data/privgw/restarts.csv
```

On Linux, `make host-test-supervisor` runs `tests/test_supervisor.sh`. It
uses `tools/fake_gw.c`, a stand-in gateway that links the real heartbeat
client, to test restarts after exit, abort(), a heartbeat stop, 10 × `kill -9`,
10 × `kill -STOP`, the CSV rows, `PRIVGW_RESTARTS` and the SIGTERM shutdown.

#!/bin/sh
# ---------------------------------------------------------------------------
# at6_fault_test.sh - AT-6 fault injection for PrivGate (FR-13, NFR-4)
#
#   1. starts privgw under privgw-sup (fresh restart log)
#   2. KILLS x `kill -9` of privgw      -> expects restart reason "signal"
#   3. STOPS x `kill -STOP` of privgw   -> expects restart reason "hang"
#      (3 missed 100 ms heartbeats -> SIGKILL -> restart)
#   4. checks every recovery in the supervisor's CSV log
#      (time_iso,restart_no,reason,exit_status,downtime_ms) and prints a
#      pass table (also OUT/at6_table.txt)
#   5. optional ring flood (FLOOD_CMD) and notes for the disk-full test
#
#   sh tools/at6_fault_test.sh
#   PRIVGW=build/fake_gw PRIVGW_ARGS= sh tools/at6_fault_test.sh   # rehearsal
#
# Settings (environment):
#   SUP=build/privgw-sup PRIVGW=build/privgw
#   PRIVGW_ARGS="-i IFNAME -o /data/privgw -q"   SUP_ARGS=""
#   KILLS=10 STOPS=10 SETTLE=3 (s between faults) RECOVERY_MAX_MS=2000
#   OUT=results/fault  DEV=/dev/privgw (QNX) or /tmp/privgw (Linux)
#   FLOOD_CMD="..."  FLOOD_SEC=30   command that floods privgw's ring, e.g.
#       on the laptop: python3 tools/vehicle_sim.py --rate max ...
#       (or run privgw with --ring 64 and the normal simulator)
#
# Disk-full test (manual, documented here):
#   QNX:   devb-ram ram capacity=4096 &   (2 MB RAM disk, 512-byte blocks)
#          mkqnx6fs -q /dev/hd1t77 && mount -t qnx6 /dev/hd1t77 /tmp/small
#          PRIVGW_ARGS="-i IFNAME -o /tmp/small -s 256K -k 100" sh tools/at6_fault_test.sh
#   Linux: sudo mount -t tmpfs -o size=2M tmpfs /mnt/small; PRIVGW_ARGS="... -o /mnt/small"
#   Expect: privgw keeps running when writes fail (ENOSPC counted, no crash
#   loop), no .pcap.part left with raw data, check_leaks.py finds 0 canaries.
#   The device names above depend on the image: check `ls /dev/hd*` after
#   devb-ram starts.
# ---------------------------------------------------------------------------
OS=$(uname -s)
SUP=${SUP:-build/privgw-sup}
PRIVGW=${PRIVGW:-build/privgw}
KILLS=${KILLS:-10}
STOPS=${STOPS:-10}
SETTLE=${SETTLE:-3}
RECOVERY_MAX_MS=${RECOVERY_MAX_MS:-2000}
OUT=${OUT:-results/fault}
FLOOD_SEC=${FLOOD_SEC:-30}
if [ "$OS" = "QNX" ]; then
    DEV=${DEV:-/dev/privgw}
    PRIVGW_ARGS=${PRIVGW_ARGS-"-i $(sh "$(dirname "$0")/pi/detect_if.sh" || echo genet0) -o /data/privgw -q"}
else
    DEV=${DEV:-/tmp/privgw}
    PRIVGW_ARGS=${PRIVGW_ARGS-"-i eth0 -o /tmp/privgw_out -q"}
fi

mkdir -p "$OUT" || exit 1
LOG=$OUT/restarts.csv
PIDFILE=$OUT/privgw.pid
TABLE=$OUT/at6_table.txt
rm -f "$LOG" "$PIDFILE"

[ -x "$SUP" ] || { echo "at6: $SUP not found"; exit 1; }
[ -x "$PRIVGW" ] || { echo "at6: $PRIVGW not found"; exit 1; }

nap()  { sleep 0.1 2>/dev/null || sleep 1; }
rows() { c=$(grep -c -v '^time_iso' "$LOG" 2>/dev/null); echo "${c:-0}"; }
stats_num() { cat "$DEV/stats" 2>/dev/null | sed -n 's/.*"'"$1"'":\([0-9][0-9]*\).*/\1/p' | head -n 1; }

# child_pid OLD: wait (10 s) for the pidfile to name a live pid != OLD
child_pid() {
    tries=100
    while :; do
        pid=$(cat "$PIDFILE" 2>/dev/null)
        [ -n "$pid" ] && [ "$pid" != "$1" ] && kill -0 "$pid" 2>/dev/null && { echo "$pid"; return 0; }
        tries=$((tries - 1)); [ $tries -le 0 ] && return 1; nap
    done
}

{
    echo "# AT-6 fault test $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# uname -a: $(uname -a)"
    echo "# $SUP --log $LOG --pidfile $PIDFILE $SUP_ARGS -- $PRIVGW $PRIVGW_ARGS"
} > "$OUT/commands.txt"

$SUP --log "$LOG" --pidfile "$PIDFILE" $SUP_ARGS -- $PRIVGW $PRIVGW_ARGS > "$OUT/sup.out" 2>&1 &
SUP_PID=$!
trap 'kill $SUP_PID 2>/dev/null' EXIT INT TERM

child=$(child_pid none) || { echo "at6: privgw did not start (see $OUT/sup.out)"; exit 1; }
echo "at6: privgw-sup $SUP_PID supervising privgw $child; settling $SETTLE s"
sleep "$SETTLE"

echo "fault  no  pid     reason  status  downtime_ms  result" > "$TABLE"
pass=0; total=0; n=0
inject() {   # inject SIGNAL EXPECTED_REASON COUNT
    i=0
    while [ $i -lt "$3" ]; do
        i=$((i + 1)); n=$((n + 1)); total=$((total + 1))
        victim=$child
        kill -"$1" "$victim" 2>/dev/null || echo "at6: kill -$1 $victim failed"
        tries=100            # 10 s for the restarted privgw's first heartbeat
        while [ "$(rows)" -lt $n ] && [ $tries -gt 0 ]; do tries=$((tries - 1)); nap; done
        row=$(grep -v '^time_iso' "$LOG" 2>/dev/null | sed -n "${n}p")
        reason=$(echo "$row" | cut -d, -f3); status=$(echo "$row" | cut -d, -f4)
        down=$(echo "$row" | cut -d, -f5)
        result=FAIL
        if [ "$reason" = "$2" ] && [ -n "$down" ] && [ "$down" -ge 0 ] 2>/dev/null &&
           [ "$down" -le "$RECOVERY_MAX_MS" ]; then
            result=PASS; pass=$((pass + 1))
        fi
        printf '%-6s %-3s %-7s %-7s %-7s %-12s %s\n' "-$1" "$i" "$victim" \
            "${reason:--}" "${status:--}" "${down:--}" "$result" | tee -a "$TABLE"
        child=$(child_pid "$victim") || { echo "at6: no new privgw after kill -$1"; break; }
        sleep "$SETTLE"
    done
}
inject 9 signal "$KILLS"
inject STOP hang "$STOPS"

restarts_seen=$(stats_num restarts)
echo "stats.restarts after the test: ${restarts_seen:-n/a} (expected $n)" | tee -a "$TABLE"

if [ -n "$FLOOD_CMD" ]; then
    before_rows=$(rows); dr0=$(stats_num drops_ring)
    echo "at6: ring flood for $FLOOD_SEC s: $FLOOD_CMD" | tee -a "$TABLE"
    sh -c "$FLOOD_CMD" > "$OUT/flood.out" 2>&1 & FLOOD_PID=$!
    sleep "$FLOOD_SEC"; kill "$FLOOD_PID" 2>/dev/null; wait "$FLOOD_PID" 2>/dev/null
    dr1=$(stats_num drops_ring)
    flood=PASS; [ "$(rows)" -ne "$before_rows" ] && flood=FAIL
    echo "ring flood: drops_ring ${dr0:-n/a} -> ${dr1:-n/a}, restarts during flood $(( $(rows) - before_rows )) : $flood" | tee -a "$TABLE"
else
    echo "ring flood: not run (set FLOOD_CMD; expect drops_ring to count, 0 restarts, 0 canaries on disk)" | tee -a "$TABLE"
fi
echo "disk full: manual, see the header of this script" | tee -a "$TABLE"

kill -TERM "$SUP_PID" 2>/dev/null; wait "$SUP_PID" 2>/dev/null
trap - EXIT INT TERM
echo "AT-6 recoveries: $pass/$total PASS (bound $RECOVERY_MAX_MS ms) - log $LOG, table $TABLE" | tee -a "$TABLE"
echo "Next: copy the output folder to the laptop and run check_leaks.py on it (0 raw canaries)."
[ "$pass" -eq "$total" ]

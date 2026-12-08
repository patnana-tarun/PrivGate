#!/bin/sh
# ---------------------------------------------------------------------------
# at9_soak.sh - AT-9 soak: memory of privgw over hours (FR-3: no per-packet
# allocation, so memory must stay flat)
#
#   HOURS=2 sh tools/at9_soak.sh       (privgw already running at demo rate)
#
# Every INTERVAL seconds one CSV row:
#   time_utc,elapsed_s,pid,mem_kb,source,pkts,restarts
#   QNX:   mem_kb = size of /proc/<pid>/as (address space), and the raw
#          `pidin -p <pid> mem` output is appended to OUT/pidin_mem.log
#   Linux: mem_kb = VmRSS from /proc/<pid>/status
# At the end: mean of the first 10 % of samples vs the last 10 %; growth
# above GROWTH_PCT (default 10) is flagged, and any pid change (= a crash /
# restart) is counted.
#
# Settings: HOURS=2 INTERVAL=60 OUT=results/soak GROWTH_PCT=10
#   PID=<pid> or PIDFILE=<file> (e.g. privgw-sup --pidfile), else the "pid"
#   from DEV/stats (DEV=/dev/privgw on QNX, /tmp/privgw on Linux)
# ---------------------------------------------------------------------------
OS=$(uname -s)
HOURS=${HOURS:-2}
INTERVAL=${INTERVAL:-60}
OUT=${OUT:-results/soak}
GROWTH_PCT=${GROWTH_PCT:-10}
if [ "$OS" = "QNX" ]; then DEV=${DEV:-/dev/privgw}; else DEV=${DEV:-/tmp/privgw}; fi
mkdir -p "$OUT" || exit 1
STAMP=$(date -u +%Y%m%d-%H%M%S)
CSV=$OUT/soak_$STAMP.csv
SAMPLES=$(awk -v h="$HOURS" -v i="$INTERVAL" 'BEGIN { n = int(h * 3600 / i); if (n < 1) n = 1; print n }')

stats_field() { cat "$DEV/stats" 2>/dev/null | sed -n 's/.*"'"$1"'":\([0-9][0-9]*\).*/\1/p' | head -n 1; }
find_pid() {
    if [ -n "$PID" ]; then echo "$PID"; return; fi
    if [ -n "$PIDFILE" ] && [ -r "$PIDFILE" ]; then cat "$PIDFILE"; return; fi
    stats_field pid
}
mem_kb() {   # prints "KB SOURCE"
    if [ -r "/proc/$1/status" ] && grep -q '^VmRSS:' "/proc/$1/status"; then
        echo "$(awk '/^VmRSS:/ { print $2 }' "/proc/$1/status") VmRSS"
    elif [ -e "/proc/$1/as" ]; then
        bytes=$(ls -ln "/proc/$1/as" 2>/dev/null | awk '{ print $5 }')
        echo "$(( ${bytes:-0} / 1024 )) proc_as"
    else
        echo "n/a none"
    fi
}

{ echo "# AT-9 soak $(date -u +%Y-%m-%dT%H:%M:%SZ) HOURS=$HOURS INTERVAL=$INTERVAL"; echo "# uname -a: $(uname -a)"; } > "$OUT/commands_$STAMP.txt"
echo "time_utc,elapsed_s,pid,mem_kb,source,pkts,restarts" > "$CSV"
echo "at9: $SAMPLES samples every $INTERVAL s -> $CSV"
start=$(date +%s)
k=0
while [ $k -lt "$SAMPLES" ]; do
    pid=$(find_pid)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        set -- $(mem_kb "$pid")
        mem=$1; src=$2
        if [ "$OS" = "QNX" ] && command -v pidin >/dev/null 2>&1; then
            { echo "== $(date -u +%H:%M:%S)"; pidin -p "$pid" mem 2>&1; } >> "$OUT/pidin_mem_$STAMP.log"
        fi
    else
        pid=${pid:-none}; mem=n/a; src=gone
    fi
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),$(( $(date +%s) - start )),$pid,$mem,$src,$(stats_field pkts),$(stats_field restarts)" >> "$CSV"
    k=$((k + 1))
    [ $k -lt "$SAMPLES" ] && sleep "$INTERVAL"
done

awk -F, -v g="$GROWTH_PCT" 'NR > 1 && $4 ~ /^[0-9]+$/ { n++; m[n] = $4; p[n] = $3 }
    NR > 1 && $4 !~ /^[0-9]+$/ { gone++ }
    END {
        if (n == 0) { print "AT-9: no memory samples (privgw not found)"; exit 1 }
        k = int(n / 10); if (k < 1) k = 1
        for (i = 1; i <= k; i++) { a += m[i]; b += m[n - k + i] }
        a /= k; b /= k
        for (i = 2; i <= n; i++) if (p[i] != p[i - 1]) changes++
        growth = (a > 0) ? (b - a) * 100 / a : 0
        verdict = (growth > g || changes > 0 || gone > 0) ? "FLAG" : "FLAT"
        printf "AT-9: %d samples, first %.0f KB, last %.0f KB, growth %.1f %% (limit %s %%), pid changes %d, missing %d -> %s\n",
               n, a, b, growth, g, changes + 0, gone + 0, verdict
        exit (verdict == "FLAT") ? 0 : 1
    }' "$CSV" | tee "$OUT/soak_$STAMP.summary.txt"

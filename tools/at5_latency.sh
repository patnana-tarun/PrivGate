#!/bin/sh
# ---------------------------------------------------------------------------
# at5_latency.sh - AT-5 latency under CPU contention (PrivGate)
#
# Scenarios (each DURATION seconds x REPEATS runs):
#   A idle   B cpu_hog at priority 10   C hog at 20   D hog at 30
# (capture thread 21, pipeline 20, writer 12, resmgr 15, supervisor 30)
#
# MODE=spawn (default): for every run the script starts its own privgw
#   with --duration DURATION --lat-csv FILE, so every run has its own exact
#   per-frame latency samples. privgw must NOT already be running.
# MODE=attach: privgw is already running (e.g. under privgw-sup); the script
#   snapshots /dev/privgw/stats before and after the hog. Latency then comes
#   from the gateway's cumulative lat_us (since gateway start), pkts/drops
#   are the difference of the two snapshots.
#
# Run the vehicle simulator on the laptop at the demo rate during the test.
#
#   sh tools/at5_latency.sh                         # defaults below
#   DURATION=60 REPEATS=1 SCENARIOS="A D" sh tools/at5_latency.sh
#
# Settings (environment):
#   DURATION=300 REPEATS=3 SCENARIOS="A B C D" OUT=results/latency
#   PRIVGW=build/privgw  PRIVGW_ARGS="-i IFNAME -o /tmp/privgw_out -q"
#   CPU_HOG=build/cpu_hog HOG_THREADS=1 (0 = one per CPU: D then starves
#   io-sock and privgw completely) HOG_DUTY=100
#   DEV=/dev/privgw (QNX) or /tmp/privgw (Linux state dir)
#   LAT_COL=0 column of the latency CSV holding nanoseconds (0 = last)
#   TEMP_CMD="..." command printing the CPU temperature in degrees C
#
# Output: OUT/<scenario>_<run>.json, OUT/summary.csv, OUT/commands.txt
# ---------------------------------------------------------------------------
OS=$(uname -s)
DURATION=${DURATION:-300}
REPEATS=${REPEATS:-3}
SCENARIOS=${SCENARIOS:-"A B C D"}
OUT=${OUT:-results/latency}
MODE=${MODE:-spawn}
PRIVGW=${PRIVGW:-build/privgw}
CPU_HOG=${CPU_HOG:-build/cpu_hog}
HOG_THREADS=${HOG_THREADS:-1}
HOG_DUTY=${HOG_DUTY:-100}
LAT_COL=${LAT_COL:-0}
if [ "$OS" = "QNX" ]; then
    DEV=${DEV:-/dev/privgw}
    PRIVGW_ARGS=${PRIVGW_ARGS:-"-i $(sh "$(dirname "$0")/pi/detect_if.sh" || echo genet0) -o /tmp/privgw_out -q"}
else
    DEV=${DEV:-/tmp/privgw}
    PRIVGW_ARGS=${PRIVGW_ARGS:-"-i eth0 -o /tmp/privgw_out -q"}
fi

mkdir -p "$OUT" || exit 1
CMDS=$OUT/commands.txt
SUMMARY=$OUT/summary.csv

log_cmd() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$CMDS"; }

# json_num JSON KEY: first number after "KEY": (empty if absent)
json_num() {
    printf '%s\n' "$1" | sed -n 's/.*"'"$2"'":\(-\{0,1\}[0-9][0-9.eE+-]*\).*/\1/p' | head -n 1
}
# json_obj JSON KEY: the {...} after "KEY": (flat objects only)
json_obj() {
    printf '%s\n' "$1" | sed -n 's/.*"'"$2"'":{\([^}]*\)}.*/\1/p' | head -n 1
}
or_na() { [ -n "$1" ] && echo "$1" || echo '"n/a"'; }

read_stats() { cat "$DEV/stats" 2>/dev/null | head -n 1; }

cpu_temp() {
    if [ -n "$TEMP_CMD" ]; then
        t=$(sh -c "$TEMP_CMD" 2>/dev/null | head -n 1)
        [ -n "$t" ] && { echo "$t"; return; }
    fi
    if [ -r /sys/class/thermal/thermal_zone0/temp ]; then
        awk '{ printf "%.1f\n", $1 / 1000 }' /sys/class/thermal/thermal_zone0/temp
        return
    fi
    echo "n/a"            # QNX on the Pi: no standard temperature interface
}

hog_prio() {
    case $1 in A) echo 0 ;; B) echo 10 ;; C) echo 20 ;; D) echo 30 ;; *) echo -1 ;; esac
}

# percentiles FILE: "p50_us p99_us max_us n" from a latency CSV in ns
percentiles() {
    awk -F, -v col="$LAT_COL" '{
            v = (col > 0) ? $col : $NF
            gsub(/[ \r]/, "", v)
            if (v ~ /^[0-9]+(\.[0-9]+)?$/) print v
        }' "$1" | sort -n | awk '
        { v[NR] = $1 }
        END {
            if (NR == 0) { print "n/a n/a n/a 0"; exit }
            i50 = int(NR * 0.50); if (i50 < NR * 0.50) i50++; if (i50 < 1) i50 = 1
            i99 = int(NR * 0.99); if (i99 < NR * 0.99) i99++; if (i99 < 1) i99 = 1
            printf "%.3f %.3f %.3f %d\n", v[i50] / 1000, v[i99] / 1000, v[NR] / 1000, NR
        }'
}

[ -x "$CPU_HOG" ] || { echo "at5: $CPU_HOG not found (make / make host)"; exit 1; }
if [ "$MODE" = "spawn" ] && [ ! -x "$PRIVGW" ]; then
    echo "at5: $PRIVGW not found"; exit 1
fi
if [ "$MODE" = "attach" ] && [ -z "$(read_stats)" ]; then
    echo "at5: MODE=attach but $DEV/stats is not readable (is privgw running?)"; exit 1
fi

{
    echo "# AT-5 latency run $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# uname -a: $(uname -a)"
    echo "# MODE=$MODE DURATION=$DURATION REPEATS=$REPEATS SCENARIOS=\"$SCENARIOS\""
    echo "# PRIVGW=$PRIVGW PRIVGW_ARGS=\"$PRIVGW_ARGS\" DEV=$DEV"
    echo "# CPU_HOG=$CPU_HOG HOG_THREADS=$HOG_THREADS HOG_DUTY=$HOG_DUTY"
    echo "# CPUs online: $(getconf _NPROCESSORS_ONLN 2>/dev/null || echo n/a)"
} >> "$CMDS"
[ -f "$SUMMARY" ] || echo "scenario,run,mode,hog_prio,hog_threads,duration_s,lat_source,p50_us,p99_us,max_us,samples,pkts,drops_bpf,drops_ring,cpu_temp_c" > "$SUMMARY"

HOG_PID=
GW_PID=
cleanup() {
    [ -n "$HOG_PID" ] && kill "$HOG_PID" 2>/dev/null
    [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null
}
trap cleanup EXIT INT TERM

for sc in $SCENARIOS; do
    prio=$(hog_prio "$sc")
    [ "$prio" -lt 0 ] && { echo "at5: unknown scenario $sc"; continue; }
    run=1
    while [ $run -le "$REPEATS" ]; do
        tag=${sc}_${run}
        echo "== AT-5 scenario $sc run $run: hog priority $prio, $DURATION s"
        started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        lat_csv=$OUT/${tag}_lat.csv
        rm -f "$lat_csv"
        HOG_PID=
        hog_cmd=
        if [ "$prio" -gt 0 ]; then
            hog_cmd="$CPU_HOG -p $prio -t $((DURATION + 4)) -n $HOG_THREADS -d $HOG_DUTY"
        fi
        if [ "$MODE" = "spawn" ]; then
            # hog first, so the whole measured window is under contention
            if [ -n "$hog_cmd" ]; then
                log_cmd "$tag: $hog_cmd"; $hog_cmd > "$OUT/${tag}_hog.txt" 2>&1 & HOG_PID=$!
                sleep 1
            fi
            gw_cmd="$PRIVGW $PRIVGW_ARGS --duration $DURATION --lat-csv $lat_csv"
            log_cmd "$tag: $gw_cmd"
            $gw_cmd > "$OUT/${tag}_privgw.txt" 2>&1 & GW_PID=$!
            sleep 3
            s0=$(read_stats)
            sleep $((DURATION > 6 ? DURATION - 6 : 1))
            s1=$(read_stats)
            wait "$GW_PID"; gw_rc=$?; GW_PID=
            [ $gw_rc -ne 0 ] && echo "at5: privgw exited with $gw_rc (see $OUT/${tag}_privgw.txt)"
        else
            s0=$(read_stats)
            if [ -n "$hog_cmd" ]; then
                hog_cmd="$CPU_HOG -p $prio -t $DURATION -n $HOG_THREADS -d $HOG_DUTY"
                log_cmd "$tag: $hog_cmd"; $hog_cmd > "$OUT/${tag}_hog.txt" 2>&1 & HOG_PID=$!
                wait "$HOG_PID"; HOG_PID=
            else
                log_cmd "$tag: idle for $DURATION s"
                sleep "$DURATION"
            fi
            s1=$(read_stats)
        fi
        [ -n "$HOG_PID" ] && { wait "$HOG_PID" 2>/dev/null; HOG_PID=; }
        temp=$(cpu_temp)

        if [ -s "$lat_csv" ]; then
            set -- $(percentiles "$lat_csv"); src=csv
        else
            lat=$(json_obj "$s1" lat_us)
            set -- "$(json_num "$lat" p50)" "$(json_num "$lat" p99)" "$(json_num "$lat" max)" "$(json_num "$lat" n)"
            src=stats_cumulative
        fi
        p50=${1:-n/a}; p99=${2:-n/a}; pmax=${3:-n/a}; nsamp=${4:-0}
        pk0=$(json_num "$s0" pkts); pk1=$(json_num "$s1" pkts)
        db0=$(json_num "$s0" drops_bpf); db1=$(json_num "$s1" drops_bpf)
        dr0=$(json_num "$s0" drops_ring); dr1=$(json_num "$s1" drops_ring)
        if [ "$MODE" = "attach" ] && [ -n "$pk0" ] && [ -n "$pk1" ]; then
            pkts=$((pk1 - pk0)); dbpf=$(( ${db1:-0} - ${db0:-0} )); dring=$(( ${dr1:-0} - ${dr0:-0} ))
        else
            pkts=${pk1:-n/a}; dbpf=${db1:-n/a}; dring=${dr1:-n/a}
        fi
        num() { case $1 in ''|n/a) echo '"n/a"' ;; *) echo "$1" ;; esac; }
        {
            echo "{\"test\":\"AT-5\",\"scenario\":\"$sc\",\"run\":$run,\"mode\":\"$MODE\","
            echo " \"hog_prio\":$prio,\"hog_threads\":$HOG_THREADS,\"hog_duty\":$HOG_DUTY,\"duration_s\":$DURATION,"
            echo " \"start_utc\":\"$started\",\"lat_source\":\"$src\","
            echo " \"lat_us\":{\"p50\":$(num "$p50"),\"p99\":$(num "$p99"),\"max\":$(num "$pmax"),\"n\":$(num "$nsamp")},"
            echo " \"pkts\":$(num "$pkts"),\"drops_bpf\":$(num "$dbpf"),\"drops_ring\":$(num "$dring"),"
            echo " \"cpu_temp_c\":$(num "$temp"),"
            echo " \"privgw_cmd\":\"$(printf '%s' "${gw_cmd:-attached}" | sed 's/"/\\"/g')\","
            echo " \"hog_cmd\":\"$(printf '%s' "${hog_cmd:-none}" | sed 's/"/\\"/g')\","
            echo " \"uname\":\"$(uname -a | sed 's/"/\\"/g')\","
            echo " \"stats_start\":$(or_na "$s0"),"
            echo " \"stats_end\":$(or_na "$s1")}"
        } > "$OUT/$tag.json"
        echo "$sc,$run,$MODE,$prio,$HOG_THREADS,$DURATION,$src,$p50,$p99,$pmax,$nsamp,$pkts,$dbpf,$dring,$temp" >> "$SUMMARY"
        echo "   p50 $p50 us  p99 $p99 us  max $pmax us  ($nsamp samples, $src)  pkts $pkts  drops bpf $dbpf ring $dring  temp $temp"
        run=$((run + 1))
        sleep 2
    done
done
echo "AT-5 done: $SUMMARY, per-run JSON in $OUT/, commands in $CMDS"

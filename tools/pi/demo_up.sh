#!/bin/sh
# ---------------------------------------------------------------------------
# demo_up.sh - start the whole PrivGate demo on the Pi with one command
#
#   cd ~/privgw && sh tools/pi/demo_up.sh             (as root)
#   POLICY=strict OUTDIR=/data/privgw sh tools/pi/demo_up.sh
#   IGNORE_PORTS=none ...   store the SSH / dashboard traffic too (default 22,WEB_PORT)
#
# Starts, in this order, each in the background with its own log:
#   1. bench_sink   accepts the simulator's MQTT / HTTP / UDP traffic
#   2. privgw-sup   supervisor, which spawns and watches privgw (live capture)
#   3. privgw-web   dashboard on http://$PI_IP:$WEB_PORT (bench cable only)
# Then waits until /dev/privgw/stats answers and prints the laptop command.
# Stop everything with: sh tools/pi/demo_down.sh
# ---------------------------------------------------------------------------
here=$(cd "$(dirname "$0")/../.." && pwd)
cd "$here" || exit 1

PI_IP=${PI_IP:-10.0.0.1}
LAPTOP=${LAPTOP:-10.0.0.2}
WEB_PORT=${WEB_PORT:-8088}
POLICY=${POLICY:-standard}
OUTDIR=${OUTDIR:-$here/out}
SIZE=${SIZE:-8M}
KEEP=${KEEP:-10}
RUN=${RUN:-$here/results/run}
DEV=/dev/privgw
[ "$(uname -s)" = "QNX" ] || DEV=${DEV_DIR:-/tmp/privgw}

IF=$(sh tools/pi/detect_if.sh) || { echo "demo_up: no network interface found (set IFACE=...)"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "demo_up: run as root (su) - /dev/bpf and /dev/privgw need it"; exit 1; }
if [ -e "$DEV/stats" ]; then echo "demo_up: already running ($DEV/stats exists); run demo_down.sh first"; exit 1; fi

mkdir -p "$OUTDIR" "$RUN" || exit 1
STATE=""
[ "$(uname -s)" = "QNX" ] || STATE="--state-dir $DEV"

echo "demo_up: interface $IF, policy $POLICY, clean pcaps -> $OUTDIR"

build/bench_sink -b "$PI_IP" -q > "$RUN/bench_sink.log" 2>&1 &
echo $! > "$RUN/bench_sink.pid"

build/privgw-sup --log "$RUN/restarts.csv" --pidfile "$RUN/privgw.pid" -- \
    build/privgw -i "$IF" -o "$OUTDIR" -s "$SIZE" -k "$KEEP" --policy "$POLICY" \
    --prio-cap 21 --prio-pipe 20 --prio-wr 12 $STATE -q \
    --ignore-ports "${IGNORE_PORTS:-22,$WEB_PORT}" \
    > "$RUN/privgw-sup.log" 2>&1 &
echo $! > "$RUN/privgw-sup.pid"

# wait up to 10 s for the gateway's files
tries=50
while [ ! -r "$DEV/stats" ] && [ $tries -gt 0 ]; do
    sleep 0.2 2>/dev/null || sleep 1; tries=$((tries - 1))
done
if [ ! -r "$DEV/stats" ]; then
    echo "demo_up: $DEV/stats did not appear; last lines of the gateway log:"
    tail -n 15 "$RUN/privgw-sup.log"
    exit 1
fi

build/privgw-web -p "$WEB_PORT" -b "$PI_IP" --dev "$DEV" \
    --raw-url "http://$LAPTOP:8090/raw" > "$RUN/privgw-web.log" 2>&1 &
echo $! > "$RUN/privgw-web.pid"
sleep 1
kill -0 "$(cat "$RUN/privgw-web.pid")" 2>/dev/null || { echo "demo_up: privgw-web exited:"; tail -n 5 "$RUN/privgw-web.log"; }

echo "demo_up: running."
echo "  stats:      cat $DEV/stats"
echo "  dashboard:  http://$PI_IP:$WEB_PORT   (open on the laptop)"
echo "  laptop:     python3 tools/vehicle_sim.py --target $PI_IP --rate 20 --duration 600 --manifest demo.jsonl"
echo "  kill test:  kill -9 \$(cat $RUN/privgw.pid)"
echo "  stop:       sh tools/pi/demo_down.sh"

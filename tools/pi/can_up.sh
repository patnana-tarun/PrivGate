#!/bin/sh
# ---------------------------------------------------------------------------
# can_up.sh - PrivGate CAN gateway on the Raspberry Pi 4 + Waveshare 2-CH CAN
# HAT (two MCP2515 on SPI0: CAN0 = CE0 / INT GPIO23, CAN1 = CE1 / INT GPIO25,
# 16 MHz crystal). privgw drives the MCP2515 itself (mcp2515:N backend):
# register access to SPI0, no QNX CAN driver, controller in LISTEN-ONLY mode
# so the gateway never transmits or ACKs on the vehicle bus.
#
#   cd ~/privgw && MODE=check    sh tools/pi/can_up.sh   (as root)
#   MODE=selftest sh tools/pi/can_up.sh    Pi only: CAN1 plays the bench bus,
#                                          CAN0 captures. Wire CAN0 H-H / L-L
#                                          to CAN1, both 120 ohm switches ON
#   MODE=desk     sh tools/pi/can_up.sh    laptop USB-CAN adapter (slcan) sends
#                                          tools/can_sim.py; CAN0 listen-only,
#                                          CAN1 only ACKs (2-node desk bus)
#   MODE=passive  sh tools/pi/can_up.sh    a real bus with its own ECUs: CAN0
#                                          listen-only, nothing on the Pi sends
#   sh tools/pi/can_down.sh                stop
#
# Options (environment): POLICY=standard BITRATE=500000 OSC=16000000
#   CAN_SPEC=mcp2515:0  OUTDIR=./out_can  SIZE=8M KEEP=10  WEB_PORT=8089
#   TXFILE=tests/datasets/can_bench.slcan TXRATE=200  RULES=can_rules.txt
#   SPI_DIV=64 (SPI0 = 500 MHz core / 64 = 7.8 MHz; the MCP2515 allows 10)
# Runs next to the Ethernet demo (demo_up.sh): own supervisor name, own
# /dev/privgw_can, own dashboard port.
# ---------------------------------------------------------------------------
here=$(cd "$(dirname "$0")/../.." && pwd)
cd "$here" || exit 1

MODE=${MODE:-selftest}
SPEC=${CAN_SPEC:-mcp2515:0}
BITRATE=${BITRATE:-500000}
OSC=${OSC:-16000000}
SPI_DIV=${SPI_DIV:-64}
POLICY=${POLICY:-standard}
OUTDIR=${OUTDIR:-$here/out_can}
SIZE=${SIZE:-8M}
KEEP=${KEEP:-10}
RUN=${RUN:-$here/results/run_can}
PI_IP=${PI_IP:-10.0.0.1}
WEB_PORT=${WEB_PORT:-8089}
TXFILE=${TXFILE:-$here/tests/datasets/can_bench.slcan}
TXRATE=${TXRATE:-200}
RULES=${RULES:-}
DEV=/dev/privgw_can
STATE=""
if [ "$(uname -s)" != "QNX" ]; then
    DEV=${DEV_DIR:-/tmp/privgw_can}
    STATE="--state-dir $DEV"
fi

[ "$(id -u)" = "0" ] || { echo "can_up: run as root (su): SPI0 / GPIO registers need it"; exit 1; }
[ -x build/privgw ] || { echo "can_up: build/privgw missing (make, then deploy.sh)"; exit 1; }

case "$SPEC" in
    mcp2515:0) OTHER=1 ;;
    mcp2515:1) OTHER=0 ;;
    *) OTHER="" ;;
esac
COMMON="--can-bitrate $BITRATE"
case "$SPEC" in mcp2515:*) COMMON="$COMMON --can-osc $OSC --spi-div $SPI_DIV" ;; esac
[ -n "$RULES" ] && COMMON="$COMMON --can-rules $RULES"

# Another driver on SPI0 would fight over the same registers.
if [ "$(uname -s)" = "QNX" ] && command -v pidin > /dev/null; then
    if pidin -F "%N" 2>/dev/null | grep -Eq "can-mcp2515|spi-bcm|io-spi"; then
        echo "can_up: WARNING an SPI / CAN driver is running (pidin: can-mcp2515 / io-spi):"
        echo "        stop it first, privgw's mcp2515 backend owns SPI0 itself"
    fi
elif [ -d /sys/class/net ] && ls /sys/class/net 2>/dev/null | grep -q "^can"; then
    echo "can_up: WARNING Linux mcp251x driver is bound (can0/can1 exist): remove the"
    echo "        mcp2515-can0 overlays from config.txt, or use CAN_SPEC=can0 (SocketCAN)"
fi

# ------------------------------------------------------------ check -------
if [ "$MODE" = "check" ]; then
    rc=0
    for ch in 0 1; do
        echo "can_up: probing MCP2515 on CE$ch (2 s, listen-only)"
        out=$(mktemp -d 2>/dev/null || echo "/tmp/can_check_$ch")
        mkdir -p "$out"
        build/privgw --can "mcp2515:$ch" $COMMON -o "$out" --state-dir none --duration 2 2>&1 |
            grep -E "mcp2515|CAN|frames|rror" | head -8
        [ "$?" = 0 ] || rc=1
        rm -rf "$out"
    done
    echo "can_up: '[mcp2515] SPI0 CEn: ... CNF ... LISTEN-ONLY' for both channels = HAT wired and alive"
    echo "        'no MCP2515 answers on SPI0' = HAT not seated, wrong board, or SPI0 used by a driver"
    echo "        'is not a Raspberry Pi 4' = this backend only runs on a Pi 4"
    exit $rc
fi

case "$MODE" in
    selftest)
        [ -n "$OTHER" ] || { echo "can_up: selftest needs CAN_SPEC=mcp2515:0 or :1"; exit 1; }
        [ -r "$TXFILE" ] || { echo "can_up: no $TXFILE (python3 tests/gen_can_datasets.py)"; exit 1; }
        # the capture chip must ACK here: the only other node is our own sender
        EXTRA="--can-active --can-tx $TXFILE --can-tx-rate $TXRATE"
        ;;
    desk)
        [ -n "$OTHER" ] || { echo "can_up: desk mode needs CAN_SPEC=mcp2515:0 or :1"; exit 1; }
        EXTRA="--can-acker $OTHER"
        ;;
    passive)
        EXTRA=""
        ;;
    *)
        echo "can_up: MODE must be check, selftest, desk or passive"; exit 1 ;;
esac

if [ -e "$DEV/stats" ]; then echo "can_up: already running ($DEV/stats exists); run can_down.sh first"; exit 1; fi
mkdir -p "$OUTDIR" "$RUN" || exit 1
echo "can_up: $MODE on $SPEC at $BITRATE bit/s, policy $POLICY, clean pcaps -> $OUTDIR"

# A second supervisor next to the Ethernet one: own name, own restart log.
build/privgw-sup --name privgw_sup_can --log "$RUN/restarts.csv" --pidfile "$RUN/privgw.pid" -- \
    build/privgw --can "$SPEC" $COMMON $EXTRA -o "$OUTDIR" -s "$SIZE" -k "$KEEP" \
    --policy "$POLICY" --prio-cap 21 --prio-pipe 20 --prio-wr 12 $STATE -q \
    > "$RUN/privgw-sup.log" 2>&1 &
echo $! > "$RUN/privgw-sup.pid"

tries=50
while [ ! -r "$DEV/stats" ] && [ $tries -gt 0 ]; do
    sleep 0.2 2>/dev/null || sleep 1; tries=$((tries - 1))
done
if [ ! -r "$DEV/stats" ]; then
    echo "can_up: $DEV/stats did not appear; last lines of the gateway log:"
    tail -n 15 "$RUN/privgw-sup.log"
    exit 1
fi

if [ -x build/privgw-web ]; then
    build/privgw-web -p "$WEB_PORT" -b "$PI_IP" --dev "$DEV" > "$RUN/privgw-web.log" 2>&1 &
    echo $! > "$RUN/privgw-web.pid"
fi

echo "can_up: running."
echo "  stats:      cat $DEV/stats      (\"link\":\"can\", \"can\":{frames, isotp_msgs, ...})"
echo "  dashboard:  http://$PI_IP:$WEB_PORT"
case "$MODE" in
    selftest)
        echo "  traffic:    CAN$OTHER sends $TXFILE in a loop at $TXRATE frames/s"
        echo "  leak check: (laptop, after scp of $OUTDIR)"
        echo "              python3 tools/check_leaks.py --manifest tests/datasets/can_bench.jsonl --policy $POLICY out_can/" ;;
    desk)
        echo "  laptop:     python3 tools/can_sim.py --slcan /dev/ttyACM0 --bitrate $BITRATE \\"
        echo "                  --duration 300 --rate 300 --manifest can_run.jsonl"
        echo "  leak check: python3 tools/check_leaks.py --manifest can_run.jsonl --policy $POLICY out_can/" ;;
    passive)
        echo "  bus:        listen-only, nothing on the Pi transmits; frames need other ECUs to ACK" ;;
esac
echo "  stop:       sh tools/pi/can_down.sh"

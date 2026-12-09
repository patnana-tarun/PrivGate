#!/bin/sh
# ---------------------------------------------------------------------------
# can_linux_up.sh - CAN interfaces for testing PrivGate on Linux (laptop, CI,
# or a Pi 4 running Raspberry Pi OS). Needs root.
#
#   sudo sh tools/can_linux_up.sh vcan            virtual bus vcan0 (no hardware)
#   sudo sh tools/can_linux_up.sh can0 500000     real controller, NORMAL mode
#   sudo sh tools/can_linux_up.sh can0 500000 listen   ... LISTEN-ONLY (passive tap)
#   sudo sh tools/can_linux_up.sh down can0       take it down
#
# Then, without root:
#   build/host/privgw --can vcan0 -o out_can --policy standard &
#   python3 tools/can_sim.py --iface vcan0 --cycles 100 --manifest run.jsonl
#   python3 tools/check_leaks.py --manifest run.jsonl --policy standard out_can
# A USB-CAN adapter in slcan mode needs no setup: privgw --can slcan:/dev/ttyACM0
# ---------------------------------------------------------------------------
set -e
[ "$(id -u)" = "0" ] || { echo "can_linux_up: run with sudo"; exit 1; }
case "${1:-}" in
    vcan)
        modprobe vcan
        ip link show vcan0 > /dev/null 2>&1 || ip link add dev vcan0 type vcan
        ip link set vcan0 mtu 72 2>/dev/null || true      # CAN FD frames too
        ip link set up vcan0
        ip -details link show vcan0 | head -3
        ;;
    down)
        ip link set "${2:-can0}" down
        ;;
    can*)
        dev=$1
        rate=${2:-500000}
        lo=off
        [ "${3:-}" = "listen" ] && lo=on
        ip link set "$dev" down 2>/dev/null || true
        ip link set "$dev" type can bitrate "$rate" listen-only "$lo" restart-ms 100
        ip link set "$dev" up
        ip -details link show "$dev" | sed -n '1,4p'
        echo "can_linux_up: $dev at $rate bit/s, listen-only $lo"
        ;;
    *)
        sed -n '3,17p' "$0"; exit 1 ;;
esac

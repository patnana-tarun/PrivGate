#!/bin/sh
# ---------------------------------------------------------------------------
# detect_if.sh - print the wired Ethernet interface name on the Pi (QNX 8.0)
#
#   IF=$(sh tools/pi/detect_if.sh)
#
# Pi 4 is normally `genet0`; Pi 5 uses the Cadence GEM driver (devs-cgem),
# so expect `cgem0` (unverified: confirm with ifconfig).
# Order of preference:
#   1. $IFACE if set (manual override, always wins)
#   2. the interface that carries the bench address $PI_IP (default 10.0.0.1)
#   3. the first non-loopback, non-wireless interface with an inet address
#   4. the first non-loopback interface at all
# Exit 1 (and print nothing) if no candidate is found.
# ---------------------------------------------------------------------------
PI_IP=${PI_IP:-10.0.0.1}

if [ -n "$IFACE" ]; then echo "$IFACE"; exit 0; fi

list=$(ifconfig -l 2>/dev/null)
if [ -z "$list" ]; then                       # Linux fallback (laptop rehearsal)
    list=$(ls /sys/class/net 2>/dev/null | tr '\n' ' ')
fi

skip() {
    case "$1" in
        lo|lo0|pflog*|enc*|gif*|stf*|bridge*|tun*|tap*|wl*|bcm*|wlan*|ath*|iwm*) return 0 ;;
    esac
    return 1
}

has_inet() { ifconfig "$1" 2>/dev/null | grep -q "inet "; }

for n in $list; do                            # 2. bench address
    skip "$n" && continue
    ifconfig "$n" 2>/dev/null | grep -q "inet $PI_IP[ /]" && { echo "$n"; exit 0; }
done
for n in $list; do                            # 3. any address
    skip "$n" && continue
    has_inet "$n" && { echo "$n"; exit 0; }
done
for n in $list; do                            # 4. anything
    skip "$n" && continue
    echo "$n"; exit 0
done
exit 1

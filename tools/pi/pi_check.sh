#!/bin/sh
# ---------------------------------------------------------------------------
# pi_check.sh - preflight on the Raspberry Pi before any demo or test run
#
#   cd ~/privgw && sh tools/pi/pi_check.sh          (as root: su)
#
# Checks everything that usually goes wrong on bench day and writes the
# setup facts every result needs (model, image, interface, temperature,
# date) to results/env.txt. Exit code = number of FAILs.
# ---------------------------------------------------------------------------
OUT=${OUT:-results}
mkdir -p "$OUT" 2>/dev/null
ENV_FILE=$OUT/env.txt
fails=0; warns=0
ok()   { echo "OK    $*"; }
warn() { echo "WARN  $*"; warns=$((warns + 1)); }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }

here=$(cd "$(dirname "$0")/../.." && pwd)
cd "$here" || exit 99

# 1. operating system
os=$(uname -s)
[ "$os" = "QNX" ] && ok "running on QNX ($(uname -r), $(uname -m))" \
                  || warn "not QNX ($os): this is a rehearsal, QNX-only checks are skipped"

# 2. root (needed for /dev/bpf and for attaching /dev/privgw)
uid=$(id -u 2>/dev/null)
[ "$uid" = "0" ] && ok "running as root" || fail "not root: run 'su' (QNX image default password: root)"

# 3. binaries copied and executable
for b in privgw privgw-sup privgw-web bench_sink cpu_hog; do
    if [ -x "build/$b" ]; then ok "build/$b present"
    elif [ -f "build/$b" ]; then fail "build/$b not executable: chmod +x build/*"
    else fail "build/$b missing: run tools/pi/deploy.sh on the laptop"; fi
done
[ -f build/www/index.html ] && ok "dashboard files in build/www" || fail "build/www/index.html missing (dashboard)"

# 4. scripts with Windows line endings break QNX sh
crlf=$(grep -l "$(printf '\r')" tools/*.sh tools/pi/*.sh 2>/dev/null)
[ -z "$crlf" ] && ok "scripts have Unix line endings" || fail "CRLF line endings in: $crlf (re-run deploy.sh)"

# 5. architecture of the binaries
if [ "$os" = "QNX" ] && command -v file >/dev/null 2>&1; then
    file build/privgw | grep -qiE "aarch64|arm" && ok "privgw is an ARM binary" || warn "build/privgw: $(file build/privgw)"
fi

# 6. capture device
if [ "$os" = "QNX" ]; then
    ls /dev/bpf* >/dev/null 2>&1 && ok "bpf device present: $(ls /dev/bpf* | tr '\n' ' ')" \
                                 || fail "no /dev/bpf: io-sock bpf missing; fallback = tcpdump -w + replay (-r)"
fi

# 7. network interface
IF=$(sh tools/pi/detect_if.sh)
if [ -n "$IF" ]; then
    addr=$(ifconfig "$IF" 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -n 1)
    ok "interface $IF (inet ${addr:-none})"
    [ -z "$addr" ] && warn "$IF has no IPv4 address: ifconfig $IF 10.0.0.1/24 up"
    echo "$IF" > "$OUT/iface.txt"
else
    fail "no Ethernet interface found: check the cable, then 'ifconfig -a'"
fi

# 8. laptop reachable (simulator + raw panel)
LAPTOP=${LAPTOP:-10.0.0.2}
if ping -c 1 "$LAPTOP" >/dev/null 2>&1; then ok "laptop $LAPTOP answers ping"
else warn "laptop $LAPTOP does not answer ping (firewall or cable); the dashboard RAW panel needs it"; fi

# 9. free space for clean pcaps
free_kb=$(df -k . 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$free_kb" ] && [ "$free_kb" -gt 204800 ] 2>/dev/null; then ok "free space $((free_kb / 1024)) MB"
elif [ -n "$free_kb" ]; then warn "only $((free_kb / 1024)) MB free: use -s 8M -k 10 (rolling)"; fi

# 10. stale instances
if [ -e /dev/privgw/stats ]; then warn "/dev/privgw already exists: a gateway is running (sh tools/pi/demo_down.sh)"; fi

# 11. temperature (for the evidence pack; read-out differs by image)
temp=""
for f in /dev/thermal /dev/thermal/temp /sys/class/thermal/thermal_zone0/temp; do
    [ -r "$f" ] && [ ! -d "$f" ] && temp=$(cat "$f" 2>/dev/null | head -n 3 | tr '
' ' ') && [ -n "$temp" ] && break
done
[ -z "$temp" ] && command -v vcgencmd >/dev/null 2>&1 && temp=$(vcgencmd measure_temp 2>/dev/null)
[ -n "$temp" ] && ok "temperature: $temp" || warn "temperature not readable here: note it by hand (or from the heatsink) in results/env.txt"

{
    echo "# PrivGate setup facts, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "uname: $(uname -a)"
    echo "iface: ${IF:-unknown}"
    echo "addr:  ${addr:-unknown}"
    echo "temp:  ${temp:-not readable}"
    echo "cpus:  $(pidin info 2>/dev/null | sed -n 's/.*Processor[0-9]*: *//p' | head -n 1)"
    echo "pi:    ${PI_MODEL:-set PI_MODEL=\"Raspberry Pi 4 Model B\" when running this}"
} > "$ENV_FILE"
echo "----"
echo "wrote $ENV_FILE; $fails FAIL, $warns WARN"
[ $fails -eq 0 ] && echo "next: sh tools/pi/demo_up.sh"
exit $fails

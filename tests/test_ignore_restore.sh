#!/bin/sh
# ---------------------------------------------------------------------------
# test_ignore_restore.sh - privgw --ignore-ports and policy restore on restart
#   sh tests/test_ignore_restore.sh [BUILD_DIR]      (default build/host)
#
# Both behaviours were found on the Pi (Step 9 demo, 13 Dec 2026):
#  1. the gateway stored its own SSH / dashboard traffic, and an
#     `ssh ... cat /dev/privgw/clean` reader made an 8 MB/s feedback loop;
#  2. a supervisor restart fell back to --policy, dropping the policy an
#     operator had set at run time (strict -> standard would mask less).
# Checks (replay, no root needed):
#  - --ignore-ports 22,8088: no frame on those ports stored, "ignored" counted
#  - replay without the option stores every port (default only for -i)
#  - bad --ignore-ports values are refused
#  - PRIVGW_RESTARTS>0 + saved .privgw-policy: that policy is applied
#  - fresh start (no PRIVGW_RESTARTS): --policy wins and is saved
#  - a policy change at run time is saved to out_dir/.privgw-policy
# Prints one OK line per check and "ALL CHECKS PASSED", or exits 1.
# ---------------------------------------------------------------------------
BUILD=${1:-build/host}
GW=$BUILD/privgw
# Files this test writes by hand stand in for ones the gateway wrote (mode
# 0644 at most), so do not inherit a group-writable umask such as 0002: the
# gateway rightly refuses a saved policy that others could write.
umask 022
[ -x "$GW" ] || { echo "FAIL: build $GW first (make host)"; exit 1; }
PY=${PYTHON:-python3}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/test_ign.XXXXXX") || exit 1
trap 'rm -rf "$WORK"' EXIT INT TERM

fail() { echo "FAIL: $*"; for f in "$WORK"/*.log; do [ -f "$f" ] && { echo "--- $f"; tail -n 20 "$f"; }; done; exit 1; }
ok()   { echo "OK   $*"; }

# pcap: 30 TCP frames, 10 each on ports 22, 8088, 1883, 0.1 s apart
"$PY" -I - "$WORK/in.pcap" <<'EOF' || fail "could not write the test pcap"
import struct, sys
def csum(data):
    if len(data) % 2: data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF
out = open(sys.argv[1], "wb")
out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
for i in range(30):
    port = (22, 8088, 1883)[i % 3]
    payload = b'{"speed_kph":%d,"note":"frame %d port %d"}' % (40 + i, i, port)
    tcp = struct.pack("!HHIIBBHHH", 40000 + i % 3, port, 1000 + i * 100, 0, 5 << 4, 0x18, 65535, 0, 0)
    src, dst = bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1])
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp + payload)) + tcp[18:]
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, i, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    frame = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + tcp + payload
    ts = 1_700_000_000 + i * 0.1
    out.write(struct.pack("<IIII", int(ts), int(round((ts % 1) * 1e6)), len(frame), len(frame)))
    out.write(frame)
EOF

# count stored frames per TCP port in every pcap of a folder -> "22:N 8088:N 1883:N"
ports_in() {
    "$PY" -I - "$1" <<'EOF'
import glob, struct, sys, collections
c = collections.Counter()
for name in glob.glob(sys.argv[1] + "/privgw-*.pcap*"):
    data = open(name, "rb").read()[24:]
    while len(data) >= 16:
        _, _, cap, _ = struct.unpack("<IIII", data[:16]); frame = data[16:16 + cap]; data = data[16 + cap:]
        if len(frame) >= 38 and frame[12:14] == b"\x08\x00" and frame[23] == 6:
            ihl = (frame[14] & 0xF) * 4; sport, dport = struct.unpack("!HH", frame[14 + ihl:18 + ihl])
            c[min(sport, dport)] += 1
print(" ".join("%d:%d" % (p, c[p]) for p in (22, 8088, 1883)))
EOF
}
stat_field() { sed -n "s/.*\"$2\":\"\{0,1\}\([a-z0-9]*\).*/\1/p" "$1/stats" | head -n 1; }

# 1. --ignore-ports 22,8088
"$GW" -r "$WORK/in.pcap" -o "$WORK/o1" --state-dir "$WORK/s1" --ignore-ports 22,8088 \
    > "$WORK/run1.log" 2>&1 || fail "replay with --ignore-ports exited non-zero"
got=$(ports_in "$WORK/o1")
[ "$got" = "22:0 8088:0 1883:10" ] || fail "--ignore-ports 22,8088 stored '$got', want '22:0 8088:0 1883:10'"
ok "--ignore-ports 22,8088: ports 22 and 8088 not stored, 1883 stored ($got)"
[ "$(stat_field "$WORK/s1" ignored)" = "20" ] || fail "stats ignored = '$(stat_field "$WORK/s1" ignored)', want 20"
ok "stats: \"ignored\":20"
grep -q "not stored (--ignore-ports): 22,8088" "$WORK/run1.log" || fail "banner does not list the ignored ports"
ok "banner lists the ignored ports"

# 2. replay default: nothing ignored
"$GW" -r "$WORK/in.pcap" -o "$WORK/o2" --state-dir "$WORK/s2" > "$WORK/run2.log" 2>&1 \
    || fail "plain replay exited non-zero"
got=$(ports_in "$WORK/o2")
[ "$got" = "22:10 8088:10 1883:10" ] || fail "plain replay stored '$got', want every port"
ok "replay without --ignore-ports stores every port ($got)"

# 3. bad values refused
for bad in 0 70000 22, ,22 abc "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17"; do
    if "$GW" -r "$WORK/in.pcap" -o "$WORK/bad" --state-dir none --ignore-ports "$bad" >/dev/null 2>&1; then
        fail "--ignore-ports '$bad' was accepted"
    fi
done
ok "bad --ignore-ports values refused (0, 70000, trailing/leading comma, text, 17 ports)"

# 4. restart restores the saved policy
mkdir -p "$WORK/o3" && echo strict > "$WORK/o3/.privgw-policy"
PRIVGW_RESTARTS=1 "$GW" -r "$WORK/in.pcap" -o "$WORK/o3" --state-dir "$WORK/s3" --policy standard \
    > "$WORK/run3.log" 2>&1 || fail "restart replay exited non-zero"
[ "$(stat_field "$WORK/s3" policy)" = "strict" ] || fail "after a restart the policy is '$(stat_field "$WORK/s3" policy)', want strict"
grep -q "restart 1: restored policy strict" "$WORK/run3.log" || fail "no 'restored policy' message"
ok "restart (PRIVGW_RESTARTS=1): saved policy strict applied over --policy standard, and reported"

# 5. fresh start: --policy wins and is saved
echo strict > "$WORK/o3/.privgw-policy"
"$GW" -r "$WORK/in.pcap" -o "$WORK/o3" --state-dir "$WORK/s4" --policy lenient \
    > "$WORK/run4.log" 2>&1 || fail "fresh replay exited non-zero"
[ "$(stat_field "$WORK/s4" policy)" = "lenient" ] || fail "fresh start used '$(stat_field "$WORK/s4" policy)', want --policy lenient"
[ "$(cat "$WORK/o3/.privgw-policy")" = "lenient" ] || fail "fresh start did not save --policy (file: $(cat "$WORK/o3/.privgw-policy"))"
ok "fresh start: --policy lenient used and saved, old saved 'strict' ignored"

# 6. a change at run time is saved (state-dir policy file, like the dashboard)
"$GW" -r "$WORK/in.pcap" -o "$WORK/o5" --state-dir "$WORK/s5" --policy standard --speed real \
    > "$WORK/run5.log" 2>&1 &
pid=$!
n=0; while [ ! -f "$WORK/s5/policy" ] && [ $n -lt 20 ]; do sleep 0.1; n=$((n + 1)); done
echo strict > "$WORK/s5/policy"
wait $pid || fail "real-speed replay exited non-zero"
[ "$(cat "$WORK/o5/.privgw-policy" 2>/dev/null)" = "strict" ] || fail "run-time change not saved (file: $(cat "$WORK/o5/.privgw-policy" 2>/dev/null))"
ok "run-time policy change standard -> strict saved to out_dir/.privgw-policy"

# 7. a saved policy that someone else could have written is not trusted
mkdir -p "$WORK/o6"
echo lenient > "$WORK/o6/.privgw-policy" && chmod 666 "$WORK/o6/.privgw-policy"
PRIVGW_RESTARTS=1 "$GW" -r "$WORK/in.pcap" -o "$WORK/o6" --state-dir "$WORK/s6" --policy strict \
    > "$WORK/run6.log" 2>&1 || fail "restart replay (writable file) exited non-zero"
[ "$(stat_field "$WORK/s6" policy)" = "strict" ] || fail "a world-writable saved policy was applied ('$(stat_field "$WORK/s6" policy)')"
grep -q "ignored .*not a private file" "$WORK/run6.log" || fail "no warning for the writable policy file"
ok "restart: world-writable saved 'lenient' ignored, --policy strict kept, warned"
mkdir -p "$WORK/o7"
echo lenient > "$WORK/o7/planted" && chmod 644 "$WORK/o7/planted"
ln -s planted "$WORK/o7/.privgw-policy"
PRIVGW_RESTARTS=1 "$GW" -r "$WORK/in.pcap" -o "$WORK/o7" --state-dir "$WORK/s7" --policy strict \
    > "$WORK/run7.log" 2>&1 || fail "restart replay (symlink) exited non-zero"
[ "$(stat_field "$WORK/s7" policy)" = "strict" ] || fail "a symlinked saved policy was applied ('$(stat_field "$WORK/s7" policy)')"
ok "restart: symlinked saved policy not followed, --policy strict kept"

echo "ALL CHECKS PASSED"

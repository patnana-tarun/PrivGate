#!/bin/sh
# ---------------------------------------------------------------------------
# test_can_stream.sh : end-to-end tests of privgw on CAN (Linux, no root)
#
#   sh tests/test_can_stream.sh [PRIVGW_BINARY] [WORK_DIR]
#   (make host-test-can runs it with build/host/privgw)
#
# 1. tests/datasets/can_*.pcap x every policy, replay: exit 0, output is
#    LINKTYPE_CAN_SOCKETCAN, same record count / lengths / timestamps, every
#    8-byte CAN header unchanged, and tools/check_leaks.py finds no canary
#    and no changed decoy (fatal: CAN rules are part of this package)
# 2. strict wipes the unknown id 0x1A0; lenient keeps it
# 3. malformed records of can_edge: header kept, data wiped
# 4. --zero-headers is refused for CAN (exit 2)
# 5. live: --can slcan:<pty> fed by a Python pseudo-terminal that answers
#    like a USB-CAN adapter and plays tests/datasets/can_bench.slcan;
#    stats mirror says "link":"can"; no canary leaks
# 6. live SocketCAN on vcan0 if it already exists (sudo modprobe vcan;
#    sudo ip link add vcan0 type vcan; sudo ip link set vcan0 up),
#    sender: tools/can_sim.py
# Python 3 standard library only.
# ---------------------------------------------------------------------------
set -u
PRIVGW=${1:-build/host/privgw}
WORK=${2:-build/host/can_test}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 2
case "$PRIVGW" in /*) ;; *) PRIVGW="$ROOT/$PRIVGW" ;; esac
rm -rf "$WORK"
mkdir -p "$WORK" || exit 2
WORK=$(cd "$WORK" && pwd)
FAILS=0
PASSES=0

RUN=""
if setarch "$(uname -m)" -R true 2>/dev/null; then RUN="setarch $(uname -m) -R"; fi

pass() { PASSES=$((PASSES + 1)); echo "  ok   $*"; }
fail() { FAILS=$((FAILS + 1)); echo "  FAIL $*"; }

run_gw() {   # run_gw OUTDIR ARGS...
    out=$1; shift
    $RUN "$PRIVGW" -q -o "$out" --state-dir none "$@" > "$out.log" 2>&1
}

# ------------------------------------------------------------ the checker --
CHECK="$WORK/cancheck.py"
cat > "$CHECK" <<'PY'
"""cancheck.py IN.pcap OUTDIR [--wiped-id HEX] [--kept-id HEX] [--malformed]
   [--count N]  -> exit 0 ok, 1 problems (printed). IN may be '-' (live)."""
import glob, os, struct, sys

def read_pcap(path):
    data = open(path, "rb").read()
    magic = struct.unpack("<I", data[:4])[0]
    order = {0xA1B2C3D4: "<", 0xA1B23C4D: "<", 0xD4C3B2A1: ">", 0x4D3CB2A1: ">"}[magic]
    link = struct.unpack(order + "I", data[20:24])[0] & 0xFFFF
    pos, recs = 24, []
    while pos < len(data):
        sec, frac, cap, wire = struct.unpack(order + "IIII", data[pos:pos + 16])
        if pos + 16 + cap > len(data):
            raise ValueError("%s: torn record at %d" % (path, pos))
        recs.append((sec, frac, data[pos + 16:pos + 16 + cap], wire))
        pos += 16 + cap
    return link, recs

def main():
    args = sys.argv[1:]
    src, outdir, opts = args[0], args[1], args[2:]
    files = sorted(glob.glob(os.path.join(outdir, "privgw-*.pcap")))
    problems = []
    if not files:
        print("no output pcap"); return 1
    out = []
    for f in files:
        link, recs = read_pcap(f)
        if link != 227:
            problems.append("%s: link type %d, want 227" % (f, link))
        out += recs
    if src != "-":
        _, inp = read_pcap(src)
        if len(inp) != len(out):
            problems.append("records in %d, out %d" % (len(inp), len(out)))
        for k, (a, b) in enumerate(zip(inp, out)):
            if a[0:2] != b[0:2] or a[3] != b[3] or len(a[2]) != len(b[2]):
                problems.append("record %d: time/length changed" % k)
            if a[2][:8] != b[2][:8]:
                problems.append("record %d: CAN header changed" % k)
        if "--malformed" in opts:
            bad = 0
            for k, (a, b) in enumerate(zip(inp, out)):
                rec = a[2]
                if len(rec) >= 8 and (rec[6] != 0 or rec[4] & 0x80 or
                                      (rec[4] > 8 and not rec[5] & 4)):
                    bad += 1
                    if any(b[2][8:]):
                        problems.append("malformed record %d: data not wiped" % k)
            if bad == 0:
                problems.append("no malformed record found in the input")
    for flag, want_zero in (("--wiped-id", True), ("--kept-id", False)):
        if flag in opts:
            ident = int(opts[opts.index(flag) + 1], 16)
            hits = [r for r in out if struct.unpack(">I", r[2][:4])[0] & 0x1FFFFFFF == ident]
            if not hits:
                problems.append("id %X not in output" % ident)
            for r in hits:
                if (not any(r[2][8:])) != want_zero:
                    problems.append("id %X: data %s" % (ident, "kept" if want_zero else "wiped"))
                    break
    if "--count" in opts:
        want = int(opts[opts.index("--count") + 1])
        if len(out) != want:
            problems.append("records out %d, want %d" % (len(out), want))
    for p in problems[:10]:
        print(p)
    return 1 if problems else 0

sys.exit(main())
PY

leaks() {   # leaks NAME POLICY DIR
    python3 -I tools/check_leaks.py --manifest "tests/datasets/$1.jsonl" --policy "$2" "$3" \
        > "$3.leaks" 2>&1
}

echo "[can] binary: $PRIVGW   work: $WORK"
[ -x "$PRIVGW" ] || { echo "[can] $PRIVGW not built"; exit 2; }
[ -f tests/datasets/can_bench.pcap ] || { echo "[can] no CAN datasets: python3 tests/gen_can_datasets.py"; exit 2; }

# ------------------------------------------------- 1. replay x policy -----
echo "[can] 1. replay every CAN dataset under every policy"
for pcap in tests/datasets/can_*.pcap; do
    name=$(basename "$pcap" .pcap)
    for policy in lenient standard strict; do
        out="$WORK/replay/$name.$policy"
        mkdir -p "$out"
        run_gw "$out" -r "$pcap" --policy "$policy" -s 1G; status=$?
        if [ $status -ne 0 ] || grep -q "Sanitizer" "$out.log"; then
            fail "$name/$policy: exit status $status ($(grep -m1 -E "Sanitizer|rror" "$out.log"))"
            continue
        fi
        extra=""
        [ "$name" = can_edge ] && extra="--malformed"
        if python3 -I "$CHECK" "$pcap" "$out" $extra > "$out.check" 2>&1; then
            pass "$name/$policy: records, headers, lengths, times kept"
        else
            fail "$name/$policy: $(head -3 "$out.check" | tr '\n' ' ')"
        fi
        if leaks "$name" "$policy" "$out"; then
            pass "$name/$policy: no canary leaked, decoys intact"
        else
            fail "$name/$policy: $(tail -3 "$out.leaks" | tr '\n' ' ')"
        fi
    done
done

# ------------------------------------------------- 2. strict allow-list ---
echo "[can] 2. strict wipes unknown ids, lenient keeps them"
if python3 -I "$CHECK" tests/datasets/can_bench.pcap "$WORK/replay/can_bench.strict" \
       --wiped-id 1A0 > "$WORK/strict.check" 2>&1 &&
   python3 -I "$CHECK" tests/datasets/can_bench.pcap "$WORK/replay/can_bench.lenient" \
       --kept-id 1A0 >> "$WORK/strict.check" 2>&1; then
    pass "0x1A0 wiped (strict), kept (lenient)"
else
    fail "allow-list: $(head -2 "$WORK/strict.check" | tr '\n' ' ')"
fi

# ------------------------------------------------- 3. raw input leaks -----
echo "[can] 3. the checker sees the canaries in the raw captures"
for name in can_bench can_edge; do
    if ! python3 -I tools/check_leaks.py --manifest "tests/datasets/$name.jsonl" \
            tests/datasets/$name.pcap > "$WORK/$name.raw.leaks" 2>&1; then
        pass "$name raw: canaries found ($(tail -1 "$WORK/$name.raw.leaks"))"
    else
        fail "$name raw: check_leaks found nothing in the unsanitized capture"
    fi
done

# ------------------------------------------------- 4. --zero-headers ------
echo "[can] 4. --zero-headers refused for CAN"
out="$WORK/zero"; mkdir -p "$out"
run_gw "$out" -r tests/datasets/can_bench.pcap --zero-headers; status=$?
if [ $status -eq 2 ] && grep -q "zero-headers" "$out.log"; then
    pass "--zero-headers with CAN: exit 2"
else
    fail "--zero-headers with CAN: exit $status"
fi

if ! grep -qs "Raspberry Pi 4\|Raspberry Pi 400\|Compute Module 4" /proc/device-tree/model; then
    out="$WORK/mcp"; mkdir -p "$out"
    run_gw "$out" --can mcp2515:0 --duration 1; status=$?
    if [ $status -ne 0 ] && grep -q "not a Raspberry Pi 4" "$out.log"; then
        pass "mcp2515 backend refuses a board that is not a Pi 4 (no /dev/mem access)"
    else
        fail "mcp2515 on a non-Pi-4 board: exit $status $(tail -2 "$out.log" | tr '\n' ' ')"
    fi
fi

# ------------------------------------------------- 5. live slcan pty ------
echo "[can] 5. live: --can slcan:<pseudo-terminal> playing can_bench.slcan"
FEED="$WORK/slcan_feed.py"
cat > "$FEED" <<'PY'
"""slcan_feed.py LINES NAMEFILE SECONDS: a fake USB-CAN adapter on a pty."""
import os, pty, select, sys, time, tty
lines = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
master, slave = pty.openpty()
tty.setraw(slave)
with open(sys.argv[2] + ".tmp", "w") as f:
    f.write(os.ttyname(slave))
os.rename(sys.argv[2] + ".tmp", sys.argv[2])
got, end = b"", time.time() + 15
while time.time() < end and b"L\r" not in got and b"O\r" not in got:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        got += os.read(master, 256)
        os.write(master, b"\r" * got.count(b"\r"))   # slcan "OK" for every command
print("commands:", got.replace(b"\r", b" ").decode(), flush=True)
for k in range(0, len(lines), 20):
    os.write(master, ("\r".join(lines[k:k + 20]) + "\r").encode())
    time.sleep(0.005)
time.sleep(float(sys.argv[3]))
PY
out="$WORK/slcan"; mkdir -p "$out"
rm -f "$WORK/pty.name"
python3 -I "$FEED" tests/datasets/can_bench.slcan "$WORK/pty.name" 6 > "$WORK/feed.log" 2>&1 &
feeder=$!
n=0
while [ ! -s "$WORK/pty.name" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
if [ -s "$WORK/pty.name" ]; then
    pty=$(cat "$WORK/pty.name")
    $RUN "$PRIVGW" -q -o "$out" --state-dir "$out.state" --policy standard \
        --can "slcan:$pty" --duration 3 > "$out.log" 2>&1; status=$?
    frames=$(grep -vc '^#' tests/datasets/can_bench.slcan)
    if [ $status -eq 0 ] && python3 -I "$CHECK" - "$out" --count "$frames" > "$out.check" 2>&1; then
        pass "slcan live: $frames frames captured as CAN records"
    else
        fail "slcan live: exit $status $(head -2 "$out.check" 2>/dev/null | tr '\n' ' ') $(tail -2 "$out.log" | tr '\n' ' ')"
    fi
    if grep -q "L" "$WORK/feed.log"; then
        pass "slcan opened listen-only (adapter got: $(sed -n 's/^commands: //p' "$WORK/feed.log"))"
    else
        fail "slcan: no listen-only command sent ($(cat "$WORK/feed.log"))"
    fi
    if grep -q '"link":"can"' "$out.state/stats" 2>/dev/null &&
       grep -q '"isotp_msgs"' "$out.state/stats"; then
        pass "stats mirror: link can + CAN counters"
    else
        fail "stats mirror: $(head -c 300 "$out.state/stats" 2>/dev/null)"
    fi
    if leaks can_bench standard "$out"; then
        pass "slcan live: no canary leaked"
    else
        fail "slcan live: $(tail -2 "$out.leaks" | tr '\n' ' ')"
    fi
else
    fail "slcan: no pseudo-terminal ($(cat "$WORK/feed.log"))"
fi
kill $feeder 2>/dev/null; wait $feeder 2>/dev/null

# ------------------------------------------------- 6. live vcan0 ----------
echo "[can] 6. live SocketCAN on vcan0"
if ip link show vcan0 2>/dev/null | grep -q "UP"; then
    out="$WORK/vcan"; mkdir -p "$out"
    $RUN "$PRIVGW" -q -o "$out" --state-dir none --policy standard --can vcan0 \
        --duration 4 > "$out.log" 2>&1 &
    gw=$!
    sleep 1
    python3 -I tools/can_sim.py --iface vcan0 --cycles 20 --rate 400 \
        --manifest "$WORK/vcan.jsonl" > "$WORK/can_sim.log" 2>&1
    wait $gw; status=$?
    if [ $status -eq 0 ] && python3 -I tools/check_leaks.py --manifest "$WORK/vcan.jsonl" \
           --policy standard "$out" > "$out.leaks" 2>&1; then
        pass "vcan0: $(tail -1 "$out.leaks")"
    else
        fail "vcan0: exit $status $(tail -2 "$out.leaks" 2>/dev/null | tr '\n' ' ')"
    fi
else
    echo "  skip vcan0 is not up (sudo sh tools/can_linux_up.sh vcan)"
fi

echo "[can] $PASSES passed, $FAILS failed"
[ $FAILS -eq 0 ] && echo "[can] ALL CAN STREAM TESTS PASSED" && exit 0
exit 1

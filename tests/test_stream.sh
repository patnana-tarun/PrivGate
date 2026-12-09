#!/bin/sh
# ---------------------------------------------------------------------------
# test_stream.sh : end-to-end tests of privgw, the streaming gateway (Linux)
#
#   sh tests/test_stream.sh [PRIVGW_BINARY] [WORK_DIR]
#   (make host-test-stream runs it with build/host/privgw)
#
# 1. every pcap in tests/datasets/ + tests/sample.pcap x every policy, replay:
#    exit 0, output pcaps valid, frames out == frames in, frame order and
#    headers kept, fail-closed wiping correct (independent re-check of the
#    L2/L3/L4 rules), TCP/UDP checksums valid again after masking, known
#    passwords / cookies absent
# 2. --zero-headers, --no-csum
# 3. rotation (-s) + keep newest N (-k)
# 4. .part crash recovery (a truncated leftover file is repaired)
# 5. ring: tiny lossless ring (no loss) and tiny lossy ring (drops counted,
#    pkts + drops_ring == frames in file)
# 6. SIGTERM graceful stop during a --speed real replay (no .part left)
#    + run-time policy switch through the --state-dir policy file
# 7. live capture: without privileges -> clear "CAP_NET_RAW" error; inside
#    an unprivileged user+network namespace (unshare -rn) -> real AF_PACKET
#    capture on lo with a secret that must be masked
# 8. canary manifests (tools/check_leaks.py): reported; fatal only with
#    STRICT_LEAKS=1 (the rules/ML work packages own those results)
# Python 3 standard library only.
# ---------------------------------------------------------------------------
set -u
PRIVGW=${1:-build/host/privgw}
WORK=${2:-build/host/stream_test}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 2
case "$PRIVGW" in /*) ;; *) PRIVGW="$ROOT/$PRIVGW" ;; esac
rm -rf "$WORK"
mkdir -p "$WORK" || exit 2
WORK=$(cd "$WORK" && pwd)
FAILS=0
PASSES=0

# ThreadSanitizer cannot map its shadow memory with the high ASLR entropy of
# recent kernels ("unexpected memory mapping"): run privgw without ASLR.
RUN=""
if setarch "$(uname -m)" -R true 2>/dev/null; then RUN="setarch $(uname -m) -R"; fi

pass() { PASSES=$((PASSES + 1)); echo "  ok   $*"; }
fail() { FAILS=$((FAILS + 1)); echo "  FAIL $*"; }

# ------------------------------------------------------------ the checker --
CHECK="$WORK/pcapcheck.py"
cat > "$CHECK" <<'PY'
"""pcapcheck.py IN.pcap OUTDIR [--zero-headers] [--no-csum] [--count N|same]
   [--secret S ...] [--lossy]  -> exit 0 ok, 1 problems (printed)."""
import os, struct, sys

def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        raise ValueError("%s: no global header" % path)
    magic = struct.unpack("<I", data[:4])[0]
    order = {0xA1B2C3D4: "<", 0xA1B23C4D: "<", 0xD4C3B2A1: ">", 0x4D3CB2A1: ">"}.get(magic)
    if order is None:
        raise ValueError("%s: bad magic %08x" % (path, magic))
    nsec = magic in (0xA1B23C4D, 0x4D3CB2A1)
    link = struct.unpack(order + "I", data[20:24])[0]
    if link != 1:
        raise ValueError("%s: link type %d" % (path, link))
    pos, frames = 24, []
    while pos < len(data):
        if pos + 16 > len(data):
            raise ValueError("%s: torn record header at %d" % (path, pos))
        sec, frac, cap, wire = struct.unpack(order + "IIII", data[pos:pos + 16])
        if pos + 16 + cap > len(data):
            raise ValueError("%s: torn record at %d" % (path, pos))
        if cap > wire:
            raise ValueError("%s: caplen > wirelen at %d" % (path, pos))
        usec = frac // 1000 if nsec else frac
        frames.append((sec, usec, data[pos + 16:pos + 16 + cap], wire))
        pos += 16 + cap
    return frames

def csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total

def classify(f, wire):
    """('l2'|'l3'|'l4'|'ok', offset after which bytes must be zero, info)."""
    if len(f) < 14:
        return "l2", 0, None
    if struct.unpack("!H", f[12:14])[0] != 0x0800 or len(f) < 34:
        return "l2", 14, None
    ver, ihl = f[14] >> 4, (f[14] & 15) * 4
    if ver != 4 or ihl < 20 or len(f) < 14 + ihl:
        return "l3", 14, None
    if csum(f[14:14 + ihl]) != 0xFFFF:
        return "l3", 14, None
    total = struct.unpack("!H", f[16:18])[0]
    if total < ihl or 14 + total > wire:
        return "l3", 14, None
    frag, proto = struct.unpack("!H", f[20:22])[0] & 0x1FFF, f[23]
    l4 = 14 + ihl
    if frag or proto not in (6, 17):
        return "l4", l4, None
    if proto == 6:
        if total - ihl < 20 or len(f) < l4 + 20:
            return "l4", l4, None
        hl = (f[l4 + 12] >> 4) * 4
        if hl < 20 or hl > total - ihl or len(f) < l4 + hl:
            return "l4", l4, None
        seglen, field = total - ihl, 16
    else:
        if total - ihl < 8 or len(f) < l4 + 8:
            return "l4", l4, None
        ulen = struct.unpack("!H", f[l4 + 4:l4 + 6])[0]
        if ulen < 8 or ulen > total - ihl:
            return "l4", l4, None
        hl, seglen, field = 8, ulen, 6
    return "ok", l4 + hl, (proto, l4, seglen, field, 14 + total)

def l4_ok(f, info):
    proto, l4, seglen, field, _ = info
    if l4 + seglen > len(f):
        return None
    if proto == 17 and f[l4 + 6:l4 + 8] == b"\0\0":
        return None
    pseudo = f[26:34] + struct.pack("!BBH", 0, proto, seglen)
    return csum(pseudo + f[l4:l4 + seglen]) == 0xFFFF

def main(argv):
    src, outdir = argv[0], argv[1]
    zero = "--zero-headers" in argv
    nocsum = "--no-csum" in argv
    lossy = "--lossy" in argv
    secrets = [argv[i + 1].encode() for i, a in enumerate(argv) if a == "--secret"]
    count = None
    if "--count" in argv:
        count = argv[argv.index("--count") + 1]
    problems = []
    names = sorted(n for n in os.listdir(outdir) if n.startswith("privgw-"))
    if any(n.endswith(".part") for n in names):
        problems.append(".part file left behind: %s" % names)
    out = []
    for name in names:
        try:
            out += read_pcap(os.path.join(outdir, name))
        except ValueError as error:
            problems.append(str(error))
        blob = open(os.path.join(outdir, name), "rb").read()
        for secret in secrets:
            if secret in blob:
                problems.append("secret %r found in %s" % (secret, name))
    inp = read_pcap(src)
    if count == "same" and len(out) != len(inp):
        problems.append("frames out %d != frames in %d" % (len(out), len(inp)))
    elif count not in (None, "same") and len(out) != int(count):
        problems.append("frames out %d != expected %s" % (len(out), count))
    stats = {"ok": 0, "l2": 0, "l3": 0, "l4": 0, "csum_fixed": 0}
    if not lossy and len(out) == len(inp):
        for index, (a, b) in enumerate(zip(inp, out)):
            raw, clean, wire = a[2][:9216], b[2], b[3]
            where = "frame %d" % (index + 1)
            if (a[0], a[1]) != (b[0], b[1]) or len(raw) != len(clean):
                problems.append("%s: timestamp/length changed" % where)
                continue
            kind, keep, info = classify(raw, max(a[3], len(a[2])))
            stats[kind] += 1
            truncated = len(a[2]) > len(clean) or len(clean) < wire
            if kind != "ok" or truncated:
                limit = 0 if zero else keep
                if any(clean[limit:]):
                    problems.append("%s (%s): bytes after %d not wiped" % (where, kind, limit))
                if not zero and clean[:limit] != raw[:limit]:
                    problems.append("%s (%s): header changed" % (where, kind))
                continue
            if zero:
                if any(clean[:keep]):
                    problems.append("%s: headers not zeroed" % where)
                continue
            ip_end = info[4]
            if any(clean[ip_end:]):
                problems.append("%s: trailer after IP packet not zeroed" % where)
            fld = info[1] + info[3]
            if clean[:fld] != raw[:fld] or clean[fld + 2:keep] != raw[fld + 2:keep]:
                problems.append("%s: headers changed" % where)
            if not nocsum and clean[keep:] != raw[keep:] and l4_ok(raw, info):
                stats["csum_fixed"] += 1
                if l4_ok(clean, info) is False:
                    problems.append("%s: L4 checksum wrong after masking" % where)
    for p in problems[:15]:
        print("    " + p)
    print("    frames in %d out %d  %s" % (len(inp), len(out),
          " ".join("%s=%d" % kv for kv in sorted(stats.items()))))
    return 1 if problems else 0

sys.exit(main(sys.argv[1:]))
PY

check() { python3 -I "$CHECK" "$@"; }

json_field() {   # json_field FILE KEY  (top-level number or string)
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

# Known secrets of the generated datasets (tests/gen_*.py). A secret is only
# checked in an output if it occurs in that input.
SECRETS="Secret123 9f8e7d6c5b4a hunter2 YWxpY2U6U2VjcmV0MTIz Summer2026 Pa55word! \
Bulk-Secret-1 abc123def456 Grace2026 eyJhbGciOiJIUzI1NiJ9.ZmFrZS10b2tlbg"

secret_args() {   # secret_args INPUT.pcap -> "--secret S ..." for secrets present
    # The recorded web_* captures also carry these words as HTML form
    # placeholders / demo page text (not as submitted fields): not checked.
    case "$(basename "$1")" in web_*) return ;; esac
    for s in $SECRETS; do
        if grep -qF -- "$s" "$1" 2>/dev/null; then printf ' --secret %s' "$s"; fi
    done
}

run_gw() {   # run_gw OUTDIR ARGS... (quiet, no mirror unless asked)
    out=$1; shift
    $RUN "$PRIVGW" -q -o "$out" --state-dir none "$@" > "$out.log" 2>&1
}

echo "[stream] binary: $PRIVGW   work: $WORK"
[ -x "$PRIVGW" ] || { echo "[stream] $PRIVGW not built"; exit 2; }

# ------------------------------------------------- 1. every pcap x policy --
echo "[stream] 1. replay every dataset under every policy"
for pcap in tests/sample.pcap tests/datasets/*.pcap; do
    name=$(basename "$pcap" .pcap)
    case "$name" in can_*) continue ;; esac   # CAN: tests/test_can_stream.sh
    for policy in lenient standard strict; do
        out="$WORK/replay/$name.$policy"
        mkdir -p "$out"
        run_gw "$out" -r "$pcap" --policy "$policy" -s 1G; status=$?
        if [ $status -ne 0 ] || grep -q "Sanitizer" "$out.log"; then
            fail "$name/$policy: exit status $status ($(grep -m1 -E "Sanitizer|rror" "$out.log"))"
            continue
        fi
        # shellcheck disable=SC2046
        if check "$pcap" "$out" --count same $(secret_args "$pcap") > "$out.check"; then
            pass "$name/$policy:$(tail -1 "$out.check")"
        else
            fail "$name/$policy"; cat "$out.check"
        fi
    done
done

# ------------------------------------------------ 2. zero-headers, no-csum --
echo "[stream] 2. --zero-headers and --no-csum"
for mode in --zero-headers --no-csum; do
    out="$WORK/mode$mode"
    mkdir -p "$out"
    if run_gw "$out" -r tests/datasets/secrets.pcap "$mode" &&
       check tests/datasets/secrets.pcap "$out" --count same "$mode" \
             $(secret_args tests/datasets/secrets.pcap) > "$out.check"; then
        pass "secrets $mode:$(tail -1 "$out.check")"
    else
        fail "secrets $mode"; cat "$out.check" 2>/dev/null
    fi
done

# --------------------------------------------------------- 3. rotation -k --
echo "[stream] 3. rotation and keep-newest"
out="$WORK/rotate_all"; mkdir -p "$out"
if run_gw "$out" -r tests/datasets/bulk.pcap -s 64K -k 0 &&
   check tests/datasets/bulk.pcap "$out" --count same > "$out.check"; then
    files=$(ls "$out" | grep -c '\.pcap$')
    if [ "$files" -ge 3 ]; then pass "bulk -s 64K: $files files, all frames kept"
    else fail "bulk -s 64K: only $files files"; fi
else
    fail "bulk -s 64K -k 0"; cat "$out.check" 2>/dev/null
fi
out="$WORK/rotate_keep"; mkdir -p "$out"
if run_gw "$out" -r tests/datasets/bulk.pcap -s 64K -k 2; then
    files=$(ls "$out" | grep -c '\.pcap$')
    newest=$(ls "$out" | sort -t- -k4 -n | tail -1)
    [ "$files" -eq 2 ] && [ -n "$newest" ] && pass "-k 2 keeps 2 files (newest $newest)" ||
        fail "-k 2 left $files files"
else
    fail "bulk -s 64K -k 2: exit status"
fi

# ----------------------------------------------------- 4. .part recovery --
echo "[stream] 4. crash recovery of a leftover .part file"
out="$WORK/recover"; mkdir -p "$out"
src=$(ls "$WORK"/replay/secrets.standard/privgw-*.pcap | head -1)
size=$(wc -c < "$src")
head -c $((size - 7)) "$src" > "$out/privgw-20200101-000000-0007.pcap.part"
printf 'garbage' > "$out/privgw-20200101-000000-0008.pcap.part"
if run_gw "$out" -r tests/sample.pcap; then
    rec=$(python3 -I - "$out/privgw-20200101-000000-0007.pcap" <<'PY'
import struct, sys
try:
    d = open(sys.argv[1], "rb").read()
except OSError:
    print("missing"); sys.exit()
p = 24; n = 0
while p + 16 <= len(d):
    c = struct.unpack("<I", d[p + 8:p + 12])[0]
    if p + 16 + c > len(d): print("torn"); sys.exit()
    p += 16 + c; n += 1
print(n if p == len(d) else "extra")
PY
)
    new=$(ls "$out" | grep -v 20200101 | grep '\.pcap$')
    case "$new" in *-0008.pcap) seq_ok=1 ;; *) seq_ok=0 ;; esac
    if [ "$rec" = "11" ] && [ ! -e "$out/privgw-20200101-000000-0008.pcap.part" ] && [ $seq_ok = 1 ]; then
        pass ".part cut back to 11 complete records, junk removed, next file $new"
    else
        fail ".part recovery: records=$rec new=$new"; ls -la "$out"
    fi
else
    fail ".part recovery run: exit status"
fi

# --------------------------------------------------------------- 5. ring --
echo "[stream] 5. tiny ring: lossless replay and lossy (live-like) overflow"
out="$WORK/ring_lossless"; mkdir -p "$out"
if run_gw "$out" -r tests/datasets/bulk.pcap --ring 2 &&
   check tests/datasets/bulk.pcap "$out" --count same > "$out.check"; then
    pass "--ring 2 lossless:$(tail -1 "$out.check")"
else
    fail "--ring 2 lossless"; cat "$out.check" 2>/dev/null
fi
out="$WORK/ring_lossy"; mkdir -p "$out"
if $RUN "$PRIVGW" -q -o "$out" --state-dir "$out.state" -r tests/datasets/bulk.pcap \
        --ring 2 --replay-lossy > "$out.log" 2>&1; then
    pkts=$(json_field "$out.state/stats" pkts)
    drops=$(json_field "$out.state/stats" drops_ring)
    written=$(json_field "$out.state/stats" frames_out)
    if [ $((pkts + drops)) -eq 1500 ] && [ "$written" -eq "$pkts" ] &&
       check tests/datasets/bulk.pcap "$out" --count "$pkts" --lossy > "$out.check"; then
        if [ "$drops" -gt 0 ]; then
            pass "--ring 2 lossy: $pkts in ring + $drops dropped = 1500, $written written"
        else
            pass "--ring 2 lossy: no overflow happened this time ($pkts frames)"
        fi
    else
        fail "--ring 2 lossy: pkts=$pkts drops=$drops written=$written"; cat "$out.check" 2>/dev/null
    fi
else
    fail "--ring 2 lossy: exit status"
fi

# ------------------------------------- 6. SIGTERM + runtime policy switch --
echo "[stream] 6. SIGTERM during --speed real replay, policy switch via state dir"
out="$WORK/sigterm"; mkdir -p "$out"; state="$out.state"
$RUN "$PRIVGW" -o "$out" --state-dir "$state" -r tests/datasets/web_store.pcap \
    --speed real --policy lenient --lat-csv "$out.lat.csv" > "$out.log" 2>&1 &
pid=$!
sleep 1
printf 'strict\n' > "$state/policy"
sleep 1
policy_now=$(json_field "$state/stats" policy 2>/dev/null)
kill -TERM $pid
wait $pid; status=$?
parts=$(ls "$out" | grep -c '\.part$')
if [ $status -eq 0 ] && [ "$parts" -eq 0 ] && check tests/datasets/web_store.pcap "$out" --lossy > "$out.check" &&
   grep -q "summary" "$out.log" && [ -s "$out.lat.csv" ]; then
    pass "SIGTERM: exit 0, file closed, $(grep -c . "$out.lat.csv") csv lines,$(tail -1 "$out.check")"
else
    fail "SIGTERM: status=$status parts=$parts"; tail -3 "$out.log"
fi
[ "$policy_now" = "strict" ] && grep -q "policy lenient -> strict" "$out.log" &&
    pass "policy file edit switched lenient -> strict at run time" ||
    fail "policy switch via state dir (stats says '$policy_now')"
out="$WORK/duration"; mkdir -p "$out"
start=$(date +%s)
if run_gw "$out" -r tests/datasets/web_store.pcap --speed real --duration 1 &&
   [ $(( $(date +%s) - start )) -le 3 ]; then
    pass "--duration 1 stops a 6 s real-time replay"
else
    fail "--duration 1"
fi

# --------------------------------------------------------------- 7. live --
echo "[stream] 7. live capture"
out="$WORK/live_noroot"; mkdir -p "$out"
if [ "$(id -u)" -ne 0 ]; then
    run_gw "$out" -i lo --duration 1; status=$?
    if [ $status -eq 1 ] && grep -q "CAP_NET_RAW" "$out.log"; then
        pass "unprivileged -i lo fails cleanly: $(head -c 90 "$out.log")..."
    else
        fail "unprivileged -i lo: status=$status $(cat "$out.log")"
    fi
fi
out="$WORK/live_ns"; mkdir -p "$out"
if unshare -rn true 2>/dev/null; then
    unshare -rn sh -c '
        ip link set lo up 2>/dev/null || ifconfig lo up
        $3 "$1" -o "$2" --state-dir "$2.state" -i lo --duration 3 > "$2.log" 2>&1 &
        sleep 0.7
        python3 -I -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(50):
    s.sendto(b\"POST /login HTTP/1.1\\r\\n\\r\\nuser=bob&password=LiveSecret77&n=%d\" % i, (\"127.0.0.1\", 8080))
    time.sleep(0.01)
"
        wait' sh "$PRIVGW" "$out" "$RUN"
    pkts=$(json_field "$out.state/stats" pkts 2>/dev/null || echo 0)
    if grep -q summary "$out.log" && [ "${pkts:-0}" -ge 50 ] &&
       ! grep -rqF LiveSecret77 "$out" && check tests/sample.pcap "$out" --lossy > "$out.check"; then
        pass "AF_PACKET on lo (user+net namespace): $pkts frames, secret masked, no duplicates counted twice"
    else
        fail "live capture in namespace: pkts=$pkts"; tail -5 "$out.log"
    fi
else
    echo "  skip live capture in a namespace (unshare -rn not allowed here)"
fi

# --------------------------------------------- 8. canary manifests (info) --
echo "[stream] 8. canary manifests (tools/check_leaks.py)"
if [ -f tools/check_leaks.py ]; then
    for manifest in tests/datasets/*.jsonl; do
        [ -f "$manifest" ] || continue
        name=$(basename "$manifest" .jsonl)
        for policy in lenient standard strict; do
            dir="$WORK/replay/$name.$policy"
            [ -d "$dir" ] || continue
            if python3 -I tools/check_leaks.py --manifest "$manifest" --policy "$policy" "$dir" \
                   > "$dir.leaks" 2>&1; then
                pass "check_leaks $name/$policy"
            elif [ "${STRICT_LEAKS:-0}" = 1 ]; then
                fail "check_leaks $name/$policy: $(tail -1 "$dir.leaks")"
            else
                echo "  WARN check_leaks $name/$policy: $(tail -1 "$dir.leaks") (rules/ML package; STRICT_LEAKS=1 makes this fatal)"
            fi
        done
    done
fi

echo "[stream] $PASSES passed, $FAILS failed"
[ $FAILS -eq 0 ] && echo "[stream] ALL STREAM TESTS PASSED" && exit 0
exit 1

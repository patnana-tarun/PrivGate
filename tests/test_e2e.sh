#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# tests/test_e2e.sh : PrivGate end-to-end privacy test (AT-3, AT-4 offline)
#
#   bash tests/test_e2e.sh [PATH/TO/privgw]        (make host-test-e2e)
#
# 1. Self-test of the tools: check_leaks.py must see EVERY canary in the
#    raw input capture, and must pass a reference-masked copy of it.
# 2. For every policy (lenient, standard, strict) and every
#    tests/datasets/canary_*.pcap: replay it through
#        privgw -r FILE -o OUT --policy P --state-dir none -k 0 -q
#    then  check_leaks.py --policy P --require-coverage
#    -> must report 0 leaked canaries and 0 changed decoys.
# 3. Live-ish test on the loopback interface (privgw -i lo + vehicle_sim.py
#    --split against a local sink). Needs CAP_NET_RAW: skipped with a clear
#    message otherwise (run with sudo, or E2E_LIVE=0 to skip).
#
# Environment: PRIVGW (binary), E2E_WAIT=SEC (wait for the binary to
# appear), POLICIES="standard", DATASETS="canary_splits ...", KEEP=1 (keep
# the work folder), E2E_LIVE=0|1|auto (default auto), PYTHON (python3).
# Prints OK / FAIL lines and "ALL CHECKS PASSED"; exit 1 on any failure.
# Never weakens a check: a leak is reported with its canary id, case and
# split position (details in WORK/<policy>/<dataset>.json).
# ---------------------------------------------------------------------------
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PRIVGW="${1:-${PRIVGW:-$ROOT/build/host/privgw}}"
PY="${PYTHON:-python3}"
TOOLS="$ROOT/tools"
DS="$ROOT/tests/datasets"
POLICIES="${POLICIES:-lenient standard strict}"
DATASETS="${DATASETS:-$(cd "$DS" && ls canary_*.pcap 2>/dev/null | sed 's/\.pcap$//' | tr '\n' ' ')}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/privgw_e2e.XXXXXX")"
FAILS=0
PIDS=""

cleanup() {
    for p in $PIDS; do kill "$p" 2>/dev/null; done
    if [ "${KEEP:-0}" = 1 ] || [ "$FAILS" -ne 0 ]; then
        echo "[e2e] work folder kept: $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

ok()   { echo "[e2e] OK   $*"; }
fail() { echo "[e2e] FAIL $*"; FAILS=$((FAILS + 1)); }

if [ -z "$DATASETS" ]; then
    echo "[e2e] no tests/datasets/canary_*.pcap: run make canary-data"; exit 1
fi

# ---- wait for the gateway binary (built concurrently by make host)
waited=0
while [ ! -x "$PRIVGW" ] && [ "$waited" -lt "${E2E_WAIT:-0}" ]; do
    sleep 5; waited=$((waited + 5))
done
if [ ! -x "$PRIVGW" ]; then
    echo "[e2e] gateway binary not found: $PRIVGW (run: make host)"; exit 1
fi

# ---- 1. tool self-test --------------------------------------------------
first="${DATASETS%% *}"
"$PY" "$TOOLS/check_leaks.py" -q --policy strict --json "$WORK/self_raw.json" \
    -m "$DS/$first.jsonl" "$DS/$first.pcap" >/dev/null 2>&1
"$PY" - "$WORK/self_raw.json" <<'EOF' && ok "self-test: check_leaks sees every canary of the raw $first.pcap" || fail "self-test: check_leaks misses canaries in the raw input"
import json, sys
r = json.load(open(sys.argv[1]))
sys.exit(0 if r["leaked"] == r["canaries_checked"] > 0 else 1)
EOF
"$PY" - "$DS/$first.pcap" "$DS/$first.jsonl" "$WORK/self_masked.pcap" "$TOOLS" <<'EOF'
# Reference masker: masks exactly the manifest canaries (standard policy).
import json, sys
sys.path.insert(0, sys.argv[4])
from pcaplib import read_pcap, decode, write_pcap
order = {"lenient": 0, "standard": 1, "strict": 2}
cans = [json.loads(l) for l in open(sys.argv[2])]
cans = [c for c in cans if c.get("kind") == "canary" and order[c.get("policy_min", "lenient")] <= 1]
def positions(c):
    kept = {i for a, b in c.get("keep", []) for i in range(a, b)}
    return [i for i, ch in enumerate(c["secret"]) if ch.isalnum() and i not in kept]
by_flow = {}
for c in cans:
    if "seq" in c:
        by_flow.setdefault(c["flow"], []).append(c)
out = []
for rec in read_pcap(sys.argv[1]).records:
    data, pkt = bytearray(rec.data), decode(rec)
    if pkt and pkt.payload:
        start = len(data) - len(pkt.payload)
        for c in by_flow.get(pkt.flow, []) if pkt.proto == 6 else []:
            for i in positions(c):
                rel = (c["seq"] + i - pkt.seq) & 0xFFFFFFFF
                if rel < len(pkt.payload):
                    data[start + rel] = 42
        if pkt.proto == 17:
            for c in cans:
                sec, j = c["secret"].encode(), data.find(c["secret"].encode(), start)
                while j >= 0:
                    for i in positions(c):
                        data[j + i] = 42
                    j = data.find(sec, j + 1)
    out.append((rec.ts, bytes(data)))
write_pcap(sys.argv[3], out)
EOF
if "$PY" "$TOOLS/check_leaks.py" -q --policy standard --require-coverage \
        -m "$DS/$first.jsonl" "$WORK/self_masked.pcap"; then
    ok "self-test: check_leaks passes a reference-masked $first.pcap"
else
    fail "self-test: check_leaks reports leaks in a reference-masked capture"
fi

# ---- 2. replay every canary dataset under every policy -------------------
for pol in $POLICIES; do
    for name in $DATASETS; do
        out="$WORK/$pol/$name"
        mkdir -p "$out"
        if ! "$PRIVGW" -r "$DS/$name.pcap" -o "$out" --policy "$pol" --state-dir none \
                -k 0 -q >"$WORK/$pol/$name.log" 2>&1; then
            fail "$pol $name: privgw exited with status $? (log: $WORK/$pol/$name.log)"
            continue
        fi
        if ! ls "$out"/*.pcap >/dev/null 2>&1; then
            fail "$pol $name: privgw wrote no pcap into $out"
            continue
        fi
        summary="$("$PY" "$TOOLS/check_leaks.py" --policy "$pol" --require-coverage \
            --json "$WORK/$pol/$name.json" --max-details 15 -m "$DS/$name.jsonl" "$out")"
        rc=$?
        line="$("$PY" -c 'import json,sys; r=json.load(open(sys.argv[1])); print("%d canaries, %d leaked, %d decoys, %d changed, %d not stored" % (r["canaries_checked"], r["leaked"], r["decoys_checked"], r["decoys_changed"], r["positional"]["missing"]))' "$WORK/$pol/$name.json" 2>/dev/null)"
        if [ $rc -eq 0 ]; then
            ok "$pol $name: $line"
        else
            fail "$pol $name: $line"
            echo "$summary" | grep -E "LEAK|CHANGED|COVERAGE|more leaks" | sed 's/^/[e2e]      /'
        fi
    done
done

# ---- 3. live-ish test on lo ---------------------------------------------
live="${E2E_LIVE:-auto}"
if [ "$live" != 0 ]; then
    if ! "$PY" -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()' 2>/dev/null; then
        echo "[e2e] SKIP live test: privgw -i lo needs CAP_NET_RAW (run as root, or"
        echo "[e2e]      sudo setcap cap_net_raw+ep $PRIVGW); replay tests above cover AT-3/AT-4"
        [ "$live" = 1 ] && fail "live test requested (E2E_LIVE=1) but not permitted"
    else
        lo="$WORK/live"
        mkdir -p "$lo/out"
        "$PY" - "$lo/ports" <<'EOF' &
# throwaway sink: accept and discard TCP on 2 free ports + UDP on 1
import socket, sys, threading
def tcp(s):
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [None for _ in iter(lambda: c.recv(65536), b"")],
                         daemon=True).start()
socks = []
for kind in (socket.SOCK_STREAM, socket.SOCK_STREAM, socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); socks.append(s)
for s in socks[:2]:
    s.listen(16); threading.Thread(target=tcp, args=(s,), daemon=True).start()
open(sys.argv[1], "w").write(" ".join(str(s.getsockname()[1]) for s in socks))
while True:
    socks[2].recv(65536)
EOF
        PIDS="$PIDS $!"
        for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$lo/ports" ] && break; sleep 0.3; done
        read -r mport hport uport < "$lo/ports"
        "$PRIVGW" -i lo -o "$lo/out" --policy standard --state-dir none -k 0 -q \
            --duration 12 >"$lo/privgw.log" 2>&1 &
        gw=$!
        sleep 1.5
        "$PY" "$TOOLS/vehicle_sim.py" --target 127.0.0.1 --mqtt-port "$mport" \
            --http-port "$hport" --udp-port "$uport" --split --rate 50 --count 300 \
            --manifest "$lo/sim.jsonl" --no-raw --seed 4242 -q >"$lo/sim.log" 2>&1
        wait "$gw"
        if "$PY" "$TOOLS/check_leaks.py" --policy standard --json "$lo/report.json" \
                -m "$lo/sim.jsonl" "$lo/out" >"$lo/check.txt" 2>&1; then
            ok "live lo (standard, --split): $(grep -E 'canaries:' "$lo/check.txt" | sed 's/^ *//')"
        else
            fail "live lo (standard, --split): see $lo/check.txt"
            grep -E "LEAK|CHANGED|canaries:|decoys:" "$lo/check.txt" | head -20 | sed 's/^/[e2e]      /'
        fi
    fi
fi

if [ "$FAILS" -eq 0 ]; then
    echo "[e2e] ALL CHECKS PASSED"
    exit 0
fi
echo "[e2e] $FAILS CHECK(S) FAILED"
exit 1

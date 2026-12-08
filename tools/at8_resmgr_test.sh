#!/bin/sh
# ---------------------------------------------------------------------------
# at8_resmgr_test.sh - AT-8 resource manager test (FR-12, NFR-5)
#
# With privgw running (as root, so it could attach /dev/privgw):
#   1. cat /dev/privgw/stats   -> one JSON line with "pkts"
#   2. cat /dev/privgw/recent  -> JSON with "items"
#   3. cat /dev/privgw/clean > /tmp/c.pcap  -> ends by itself (EOF), pcap magic,
#      and `tcpdump -r` reads it if tcpdump is installed
#   4. echo strict > /dev/privgw/policy, read back "strict"
#   5. the same write as a non-root user is refused, policy unchanged
#   6. the original policy is restored
#
#   sh tools/at8_resmgr_test.sh            (run it as root on the Pi)
#
# Settings: DEV=/dev/privgw (Linux: the state dir /tmp/privgw; clean is
#   QNX-only there and is skipped), NONROOT_USER=qnxuser, OUT=results/resmgr
# Non-root write: as root the script tries, in order,
#   on -u USER sh -c ...      (QNX `on` utility)
#   su USER -c ...            (QNX / Linux su; root needs no password)
#   setpriv / runuser         (Linux)
# If none works it prints the manual check: log in as qnxuser
# (ssh qnxuser@10.0.0.1) and run `echo lenient > /dev/privgw/policy`;
# expected "Permission denied".
# ---------------------------------------------------------------------------
OS=$(uname -s)
if [ "$OS" = "QNX" ]; then DEV=${DEV:-/dev/privgw}; else DEV=${DEV:-/tmp/privgw}; fi
NONROOT_USER=${NONROOT_USER:-qnxuser}
[ "$OS" != "QNX" ] && [ "$NONROOT_USER" = "qnxuser" ] && ! id qnxuser >/dev/null 2>&1 && NONROOT_USER=nobody
OUT=${OUT:-results/resmgr}
PCAP=${PCAP:-/tmp/c.pcap}
mkdir -p "$OUT" || exit 1
REPORT=$OUT/at8_report.txt
: > "$REPORT"
pass=0; fail=0; skip=0
result() {   # result PASS|FAIL|SKIP "text"
    printf '%-4s  %s\n' "$1" "$2" | tee -a "$REPORT"
    case $1 in PASS) pass=$((pass + 1)) ;; FAIL) fail=$((fail + 1)) ;; *) skip=$((skip + 1)) ;; esac
}

# run_limited SECONDS CMD...: run with a watchdog (QNX has no `timeout`)
run_limited() {
    limit=$1; shift
    "$@" & pid=$!
    ( sleep "$limit"; kill -9 $pid 2>/dev/null ) & dog=$!
    wait $pid; rc=$?
    kill $dog 2>/dev/null; wait $dog 2>/dev/null
    return $rc
}

# as_user CMD: run "sh -c CMD" as the non-root user; 99 = no way to switch
as_user() {
    if [ "$(id -u)" -ne 0 ]; then sh -c "$1"; return $?; fi
    if [ "$OS" = "QNX" ] && command -v on >/dev/null 2>&1; then
        on -u "$NONROOT_USER" sh -c "$1"; rc=$?; [ $rc -ne 127 ] && return $rc
    fi
    if command -v su >/dev/null 2>&1; then
        su "$NONROOT_USER" -c "$1" </dev/null; rc=$?
        [ $rc -ne 125 ] && [ $rc -ne 126 ] && [ $rc -ne 127 ] && return $rc
        su -s /bin/sh "$NONROOT_USER" -c "$1" </dev/null; rc=$?
        [ $rc -ne 125 ] && [ $rc -ne 126 ] && [ $rc -ne 127 ] && [ $rc -ne 1 ] && return $rc
    fi
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$NONROOT_USER" -- sh -c "$1"; return $?
    fi
    return 99
}

{ echo "# AT-8 $(date -u +%Y-%m-%dT%H:%M:%SZ) uid=$(id -u) DEV=$DEV"; echo "# uname -a: $(uname -a)"; } >> "$REPORT"
[ -e "$DEV/stats" ] || { result FAIL "$DEV/stats does not exist (is privgw running? as root?)"; exit 1; }
ls -l "$DEV" >> "$REPORT" 2>&1

# 1. stats
stats=$(run_limited 5 cat "$DEV/stats")
if printf '%s' "$stats" | grep -q '"pkts":'; then
    result PASS "cat $DEV/stats: $(printf '%s' "$stats" | cut -c1-80)..."
else
    result FAIL "cat $DEV/stats: no \"pkts\" key"
fi

# 2. recent
recent=$(run_limited 5 cat "$DEV/recent")
if printf '%s' "$recent" | grep -q '"items"'; then
    result PASS "cat $DEV/recent: $(printf '%s' "$recent" | wc -c | tr -d ' ') bytes of JSON"
else
    result FAIL "cat $DEV/recent: no \"items\" key"
fi

# 3. clean
if [ -e "$DEV/clean" ]; then
    rm -f "$PCAP"
    if run_limited 15 sh -c "cat '$DEV/clean' > '$PCAP'"; then
        magic=$(od -An -tx1 -N4 "$PCAP" 2>/dev/null | tr -d ' \n')
        [ -z "$magic" ] && magic=$(hexdump -n 4 -e '4/1 "%02x"' "$PCAP" 2>/dev/null)
        size=$(wc -c < "$PCAP" | tr -d ' ')
        case $magic in
            d4c3b2a1|a1b2c3d4|4d3cb2a1|a1b23c4d)
                result PASS "cat $DEV/clean > $PCAP: EOF reached, $size bytes, pcap magic $magic" ;;
            *)  result FAIL "cat $DEV/clean: bad pcap magic '$magic' ($size bytes)" ;;
        esac
        if command -v tcpdump >/dev/null 2>&1; then
            frames=$(tcpdump -nn -r "$PCAP" 2>/dev/null | wc -l | tr -d ' ')
            result PASS "tcpdump -r $PCAP: $frames frames"
        else
            result SKIP "tcpdump not installed (on the laptop: tcpdump -r c.pcap)"
        fi
    else
        result FAIL "cat $DEV/clean did not end within 15 s (expected EOF)"
    fi
else
    result SKIP "$DEV/clean not present (QNX resource manager only)"
fi

# 4. policy change by root
orig=$(head -n 1 "$DEV/policy" 2>/dev/null | tr -d ' \r\n')
[ -n "$orig" ] || orig=standard
if [ "$(id -u)" -eq 0 ] || [ -w "$DEV/policy" ]; then
    if echo strict > "$DEV/policy" 2>>"$REPORT"; then
        sleep 1     # the Linux mirror polls every 250 ms; QNX is immediate
        now=$(head -n 1 "$DEV/policy" | tr -d ' \r\n')
        [ "$now" = "strict" ] && result PASS "echo strict > policy -> reads back '$now'" \
                              || result FAIL "policy reads '$now' after writing strict"
    else
        result FAIL "echo strict > $DEV/policy failed as uid $(id -u)"
    fi
    if [ "$OS" = "QNX" ]; then           # the Linux mirror is a plain file
        if echo bogus > "$DEV/policy" 2>/dev/null; then
            result FAIL "unknown policy name accepted"
        else
            result PASS "echo bogus > policy refused (EINVAL)"
        fi
    fi
else
    result SKIP "not root: policy write by root not tested"
fi

# 5. non-root write refused
before=$(head -n 1 "$DEV/policy" | tr -d ' \r\n')
as_user "echo lenient > '$DEV/policy'" 2>>"$REPORT"
rc=$?
sleep 1
after=$(head -n 1 "$DEV/policy" | tr -d ' \r\n')
if [ $rc -eq 99 ]; then
    result SKIP "could not switch to $NONROOT_USER; check by hand: ssh $NONROOT_USER@<pi>, echo lenient > $DEV/policy -> Permission denied"
elif [ $rc -ne 0 ] && [ "$after" = "$before" ]; then
    result PASS "non-root ($NONROOT_USER) write refused (exit $rc), policy still '$after'"
else
    result FAIL "non-root write: exit $rc, policy '$before' -> '$after'"
fi

# 6. restore
if [ "$(id -u)" -eq 0 ] || [ -w "$DEV/policy" ]; then
    echo "$orig" > "$DEV/policy" && sleep 1
    restored=$(head -n 1 "$DEV/policy" | tr -d ' \r\n')
    [ "$restored" = "$orig" ] && result PASS "policy restored to '$orig'" \
                              || result FAIL "policy is '$restored', expected '$orig'"
fi

echo "AT-8: $pass PASS, $fail FAIL, $skip SKIP - report $REPORT" | tee -a "$REPORT"
[ $fail -eq 0 ]

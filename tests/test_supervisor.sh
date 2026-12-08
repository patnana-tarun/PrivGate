#!/bin/sh
# ---------------------------------------------------------------------------
# test_supervisor.sh - Linux test of privgw-sup with the fake_gw child
#   sh tests/test_supervisor.sh [BUILD_DIR]      (default build/host)
#
# Checks: restart after exit, after abort(), after a heartbeat stop,
# 10 x kill -9 and 10 x kill -STOP from outside (each recovered within the
# bound), CSV rows and reasons, PRIVGW_RESTARTS in the child's environment,
# SIGTERM shutdown, and fake_gw running unsupervised.
# Prints one OK line per check and "ALL CHECKS PASSED", or exits 1.
# ---------------------------------------------------------------------------
BUILD=${1:-build/host}
SUP=$BUILD/privgw-sup
GW=$BUILD/fake_gw
RECOVERY_MS_MAX=${RECOVERY_MS_MAX:-2000}

[ -x "$SUP" ] && [ -x "$GW" ] || { echo "FAIL: build $SUP and $GW first"; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/test_sup.XXXXXX") || exit 1
SUP_PID=
cleanup() {
    [ -n "$SUP_PID" ] && kill "$SUP_PID" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM
ulimit -c 0 2>/dev/null
T0=$(date +%s)

fail() { echo "FAIL: $*"; for f in "$WORK"/*.csv "$WORK"/*.out; do [ -f "$f" ] && { echo "--- $f"; tail -n 30 "$f"; }; done; exit 1; }
ok()   { echo "OK   $*"; }
nap()  { sleep 0.1 2>/dev/null || sleep 1; }
rows() { c=$(grep -c -v '^time_iso' "$1" 2>/dev/null); echo "${c:-0}"; }

# wait_rows FILE N SECONDS: until FILE has N data rows
wait_rows() {
    tries=$(( $3 * 10 ))
    while [ "$(rows "$1")" -lt "$2" ]; do
        tries=$((tries - 1)); [ $tries -le 0 ] && return 1; nap
    done
    return 0
}

# check_rows FILE FROM TO REASON STATUS: rows FROM..TO have that reason,
# exit status, restart_no = row number and 0 <= downtime <= max
check_rows() {
    grep -v '^time_iso' "$1" | awk -F, -v from="$2" -v to="$3" -v reason="$4" \
        -v status="$5" -v max="$RECOVERY_MS_MAX" '
        NR >= from && NR <= to {
            if (NF != 5 || $2 != NR || $3 != reason || $4 != status ||
                $5 !~ /^[0-9]+$/ || $5 + 0 > max) { print "bad row " NR ": " $0; bad = 1 }
            if ($5 + 0 > worst) worst = $5 + 0
            n++
        }
        END { if (n != to - from + 1) { print "expected " (to - from + 1) " rows, got " n; bad = 1 }
              if (!bad) print "max downtime " worst " ms"; exit bad }'
}

# run_bounded SECONDS CMD...: run CMD, fail if it takes longer
run_bounded() {
    limit=$1; shift
    "$@" & pid=$!
    tries=$((limit * 10))
    while kill -0 $pid 2>/dev/null; do
        tries=$((tries - 1))
        [ $tries -le 0 ] && { kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null; return 124; }
        nap
    done
    wait $pid
}

# ---- 1. child exits: 3 restarts, then --max-restarts gives up (status 1)
run_bounded 15 "$SUP" -q --backoff-ms 50 --max-restarts 3 --log "$WORK/exit.csv" -- \
    "$GW" -q --exit-after 300 --exit-code 3 > "$WORK/exit.out" 2>&1
rc=$?
[ $rc -eq 1 ] || fail "exit test: supervisor status $rc, expected 1"
msg=$(check_rows "$WORK/exit.csv" 1 3 exit 3) || fail "exit test: $msg"
[ "$(rows "$WORK/exit.csv")" -eq 3 ] || fail "exit test: expected exactly 3 rows"
head -n 1 "$WORK/exit.csv" | grep -q '^time_iso,restart_no,reason,exit_status,downtime_ms$' \
    || fail "CSV header missing"
ok "restart after exit (3 rows, reason exit, status 3, $msg)"

# ---- 2. child crashes with abort(): reason signal, status 6
run_bounded 15 "$SUP" -q --backoff-ms 50 --max-restarts 2 --log "$WORK/crash.csv" -- \
    "$GW" -q --crash-after 300 > "$WORK/crash.out" 2>&1
msg=$(check_rows "$WORK/crash.csv" 1 2 signal 6) || fail "crash test: $msg"
ok "restart after abort() (reason signal, status 6, $msg)"

# ---- 3. child stops beating: reason hang, SIGKILL (9)
run_bounded 15 "$SUP" -q --backoff-ms 50 --max-restarts 2 --log "$WORK/hang.csv" -- \
    "$GW" -q --hang-after 300 > "$WORK/hang.out" 2>&1
msg=$(check_rows "$WORK/hang.csv" 1 2 hang 9) || fail "hang test: $msg"
ok "restart after missed heartbeats (reason hang, status 9, $msg)"

# ---- 4./5. 10 x kill -9 and 10 x kill -STOP from outside
LOG=$WORK/kill.csv
"$SUP" --pidfile "$WORK/child.pid" --log "$LOG" -- "$GW" > "$WORK/kill.out" 2>&1 &
SUP_PID=$!
wait_child() {   # until the pidfile names a live child other than $1
    tries=50
    while :; do
        pid=$(cat "$WORK/child.pid" 2>/dev/null)
        [ -n "$pid" ] && [ "$pid" != "$1" ] && kill -0 "$pid" 2>/dev/null && { echo "$pid"; return 0; }
        tries=$((tries - 1)); [ $tries -le 0 ] && return 1; nap
    done
}
child=$(wait_child none) || fail "supervised child did not start"
sleep 1
n=0
for kind in KILL STOP; do
    i=0
    while [ $i -lt 10 ]; do
        i=$((i + 1)); n=$((n + 1))
        kill -$kind "$child" || fail "kill -$kind $child"
        wait_rows "$LOG" $n 5 || fail "no recovery after kill -$kind #$i"
        child=$(wait_child "$child") || fail "no new child after kill -$kind #$i"
        sleep 1 2>/dev/null       # let the new child beat for a while
    done
done
msg=$(check_rows "$LOG" 1 10 signal 9) || fail "kill -9 rows: $msg"
ok "10 x kill -9 recovered (reason signal, status 9, $msg)"
msg=$(check_rows "$LOG" 11 20 hang 9) || fail "kill -STOP rows: $msg"
ok "10 x kill -STOP recovered (reason hang, status 9, $msg)"
grep -q 'PRIVGW_RESTARTS=20 supervised=1' "$WORK/kill.out" \
    || fail "child did not see PRIVGW_RESTARTS=20"
ok "child environment: PRIVGW_SUP=1, PRIVGW_RESTARTS counts 0..20"
grep -q '^\[privgw-sup\] restart: .*,20,hang,9,' "$WORK/kill.out" \
    || fail "restart rows not printed on stdout"
ok "restart rows also printed on stdout"

# ---- 6. SIGTERM to the supervisor stops child and supervisor (status 0)
kill -TERM "$SUP_PID"
tries=50
while kill -0 "$SUP_PID" 2>/dev/null; do
    tries=$((tries - 1)); [ $tries -le 0 ] && fail "supervisor ignored SIGTERM"; nap
done
wait "$SUP_PID"; rc=$?
SUP_PID=
[ $rc -eq 0 ] || fail "supervisor exit status $rc after SIGTERM"
kill -0 "$child" 2>/dev/null && fail "child $child still running after SIGTERM"
[ -f "$WORK/child.pid" ] && fail "pidfile not removed"
grep -q 'fake_gw: stopped by signal' "$WORK/kill.out" || fail "child did not get SIGTERM"
ok "SIGTERM forwarded to the child, supervisor exits 0"

# ---- 7. heartbeat client when not supervised / supervisor unreachable
out=$(unset PRIVGW_SUP PRIVGW_HB_FD; "$GW" --exit-after 200 2>&1) || fail "unsupervised fake_gw failed"
echo "$out" | grep -q 'supervised=0' || fail "unsupervised: $out"
out=$(unset PRIVGW_HB_FD; PRIVGW_SUP=1 "$GW" --exit-after 200 2>&1) || fail "fake_gw without fd failed"
echo "$out" | grep -q 'pg_hb_init failed' || fail "missing fd not reported: $out"
ok "heartbeat client: no-op when unsupervised, reports a missing supervisor"

# ---- 8. bad command: first spawn fails -> status 1, no restart loop
run_bounded 5 "$SUP" -q -- "$WORK/does-not-exist" > "$WORK/bad.out" 2>&1
rc=$?
[ $rc -eq 1 ] || fail "missing program: status $rc, expected 1"
ok "missing program reported, no restart loop"

T1=$(date +%s)
[ $((T1 - T0)) -le 90 ] || fail "took $((T1 - T0)) s (bound 90 s)"
ok "total time $((T1 - T0)) s (bound 90 s)"
echo "ALL CHECKS PASSED"

#!/bin/sh
# ---------------------------------------------------------------------------
# demo_down.sh - stop everything demo_up.sh started (web, supervisor+gateway,
# sink). The supervisor is stopped with SIGTERM first so it shuts privgw down
# cleanly: privgw then closes its current .pcap.part and renames it.
# ---------------------------------------------------------------------------
here=$(cd "$(dirname "$0")/../.." && pwd)
RUN=${RUN:-$here/results/run}

stop() {
    f=$RUN/$1.pid
    [ -f "$f" ] || return 0
    pid=$(cat "$f")
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null
        n=30
        while kill -0 "$pid" 2>/dev/null && [ $n -gt 0 ]; do sleep 0.1 2>/dev/null || sleep 1; n=$((n - 1)); done
        kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null
        echo "demo_down: stopped $1 ($pid)"
    fi
    rm -f "$f"
}

stop privgw-web
stop privgw-sup          # the supervisor terminates privgw itself
# privgw.pid is written by the supervisor; stop the child too if it survived
stop privgw
stop bench_sink
echo "demo_down: done. Restart log: $RUN/restarts.csv"

#!/bin/sh
# ---------------------------------------------------------------------------
# test_web.sh - automatic test of privgw-web (Linux build)
#
#   make host-test-web            (builds build/host/privgw-web, runs this)
#   WEB_BIN=path/to/privgw-web sh tests/test_web.sh
#
# Starts privgw-web on free ports against a temporary state folder holding
# fake stats/recent/policy files, then checks every route with curl: static
# files, API answers and headers, policy validation and the CSRF check, path
# traversal attempts, oversized requests, wrong methods, a missing gateway
# folder, a slow client, and that DEV/clean is never served. Finally it runs
# privgw_web/mock_state.py (UI mock) behind privgw-web and checks that a
# policy change reaches it. Prints one OK line per check and
# "ALL CHECKS PASSED", or FAIL and exits 1.
# ---------------------------------------------------------------------------
set -u
cd "$(dirname "$0")/.." || exit 1
WEB_BIN=${WEB_BIN:-build/host/privgw-web}
if [ ! -x "$WEB_BIN" ]; then
    make "$WEB_BIN" >/dev/null || { echo "FAIL: cannot build $WEB_BIN"; exit 1; }
fi
command -v curl >/dev/null || { echo "FAIL: curl is required"; exit 1; }
command -v python3 >/dev/null || { echo "FAIL: python3 is required"; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/test_web.XXXXXX") || exit 1
DEV="$WORK/dev"
mkdir -p "$DEV"
PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

fail() { echo "FAIL: $*"; [ -f "$WORK/web.log" ] && sed 's/^/  web.log: /' "$WORK/web.log" | tail -5; exit 1; }
ok() { printf 'OK   %s\n' "$*"; }

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

# wait_http URL: up to 5 s for any HTTP answer
wait_http() {
    i=0
    while [ $i -lt 50 ]; do
        curl -s -o /dev/null --max-time 1 "$1" && return 0
        sleep 0.1; i=$((i + 1))
    done
    return 1
}

# status METHOD PATH [curl args...]: prints the HTTP status code
status() {
    method=$1; path=$2; shift 2
    if [ "$method" = HEAD ]; then set -- -I "$@"; else set -- -X "$method" "$@"; fi
    curl -s -o "$WORK/body" -D "$WORK/head" --max-time 5 --path-as-is "$@" \
        "http://127.0.0.1:$PORT$path" -w '%{http_code}'
}

# raw REQUEST: sends bytes as-is, prints the status line
raw() {
    printf '%b' "$1" | python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(sys.stdin.buffer.read())
data = b""
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
except socket.timeout:
    pass
sys.stdout.write(data.split(b"\r\n", 1)[0].decode("latin-1"))
' "$PORT"
}

# ---------------------------------------------------------------- fixtures
STATS='{"t":1765090800,"uptime_s":12,"pid":4242,"mode":"live","iface":"genet0","pkts":120344,"bytes":88410213,"drops_bpf":0,"drops_ring":0,"rejects":{"l2":3,"l3":11,"l4":0,"decode":2,"trunc":0},"masked":{"password":5,"token":4,"email":3,"phone":0,"card":1,"vin":12,"gps":24,"id":1,"ai":3},"masked_total":53,"restarts":0,"policy":"standard","model":"logreg-v1 (24 features)","mock":true}'
printf '%s\n' "$STATS" > "$DEV/stats"
printf '%s\n' '{"items":[{"t":1765090800.1,"proto":"MQTT","src":"10.0.0.2:51234","dst":"10.0.0.1:1883","len":143,"masks":1,"ai":0,"text":"vin ZQX**************"}],"ai_catches":[]}' > "$DEV/recent"
printf 'standard\n' > "$DEV/policy"
printf 'RAW-CLEAN-STREAM-MARKER' > "$DEV/clean"
# private copy of the dashboard with a symlink that points outside it
cp -R privgw_web/www "$WORK/www" || fail "copy www"
mkdir -p "$WORK/www/sub" "$WORK/empty"
printf 'SECRET-OUTSIDE-WWW\n' > "$WORK/outside.txt"
ln -s "$WORK/outside.txt" "$WORK/www/escape.txt" || fail "symlink"

PORT=$(free_port)
"$WEB_BIN" -p "$PORT" -b 127.0.0.1 --dev "$DEV" --www "$WORK/www" --raw-url http://127.0.0.1:1/raw --prio 0 \
    > "$WORK/web.log" 2>&1 &
WEB_PID=$!
PIDS="$WEB_PID"
wait_http "http://127.0.0.1:$PORT/" || fail "privgw-web did not start"
ok "privgw-web listening on 127.0.0.1:$PORT"

# ------------------------------------------------------------ static files
[ "$(status GET /)" = 200 ] && grep -q 'PrivGate' "$WORK/body" && grep -qi '^content-type: text/html' "$WORK/head" \
    || fail "GET / should serve the dashboard"
ok "GET / -> 200 text/html dashboard"
[ "$(status GET /app.js)" = 200 ] && grep -qi '^content-type: text/javascript' "$WORK/head" || fail "GET /app.js"
[ "$(status GET /style.css)" = 200 ] && grep -qi '^content-type: text/css' "$WORK/head" || fail "GET /style.css"
ok "GET /app.js, /style.css -> 200 with content types"
python3 -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
data = b""
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
head, _, body = data.partition(b"\r\n\r\n")
sys.exit(0 if head.startswith(b"HTTP/1.1 200") and b"Content-Length: " in head and body == b"" else 1)
' "$PORT" || fail "HEAD / should send headers only"
ok "HEAD / -> 200, no body"
[ "$(status GET /nope.html)" = 404 ] || fail "missing file should be 404"
ok "GET /nope.html -> 404"

# --------------------------------------------------------------------- API
[ "$(status GET /api/stats)" = 200 ] || fail "GET /api/stats"
[ "$(cat "$WORK/body")" = "$STATS" ] || fail "/api/stats body differs from DEV/stats"
grep -qi '^cache-control: no-store' "$WORK/head" || fail "/api/stats needs Cache-Control: no-store"
grep -qi '^content-type: application/json' "$WORK/head" || fail "/api/stats content type"
ok "GET /api/stats -> 200, exact file contents, JSON, no-store"
[ "$(status GET '/api/stats?_=1')" = 200 ] || fail "query string on /api/stats"
ok "GET /api/stats?_=1 -> 200 (query ignored)"
printf '%s\n' "$STATS" | sed 's/"pkts":120344/"pkts":120999/' > "$DEV/stats.tmp" && mv "$DEV/stats.tmp" "$DEV/stats"
status GET /api/stats >/dev/null; grep -q '"pkts":120999' "$WORK/body" || fail "stats must be read fresh"
ok "GET /api/stats re-reads the file on every request"
[ "$(status GET /api/recent)" = 200 ] && grep -q 'ZQX\*\*' "$WORK/body" || fail "GET /api/recent"
ok "GET /api/recent -> 200"
[ "$(status GET /api/config)" = 200 ] && grep -q '"raw_url":"http://127.0.0.1:1/raw"' "$WORK/body" \
    && grep -q "\"dev\":\"$DEV\"" "$WORK/body" || fail "GET /api/config"
ok "GET /api/config -> raw_url + dev"
[ "$(status GET /api/policy)" = 200 ] && grep -q '"policy":"standard"' "$WORK/body" || fail "GET /api/policy"
ok "GET /api/policy -> standard"
[ "$(status GET /api/nothing)" = 404 ] && grep -q '"error"' "$WORK/body" || fail "unknown API route"
ok "GET /api/nothing -> 404 JSON"

# ------------------------------------------------------------------ policy
[ "$(status POST /api/policy --data-binary strict)" = 200 ] && grep -q '"policy":"strict"' "$WORK/body" \
    && [ "$(cat "$DEV/policy")" = strict ] || fail "POST strict"
ok "POST /api/policy 'strict' -> 200, DEV/policy = strict"
[ "$(status POST /api/policy -H 'Content-Type: application/json' --data-binary '{"policy":"lenient"}')" = 200 ] \
    && [ "$(cat "$DEV/policy")" = lenient ] || fail "POST JSON lenient"
ok "POST /api/policy {\"policy\":\"lenient\"} -> 200, DEV/policy = lenient"
[ "$(status POST /api/policy --data-binary "$(printf 'standard\n')")" = 200 ] && [ "$(cat "$DEV/policy")" = standard ] \
    || fail "POST standard with newline"
ok "POST /api/policy 'standard\\n' -> 200"
for bad in evil STRICT 'strict; rm -rf /' '{"policy":"off"}' '{"mode":"strict"}' '' 'stric'; do
    code=$(status POST /api/policy --data-binary "$bad")
    [ "$code" = 400 ] && grep -q '"error"' "$WORK/body" || fail "bad policy '$bad' gave $code"
    [ "$(cat "$DEV/policy")" = standard ] || fail "bad policy '$bad' changed DEV/policy"
done
ok "POST bad policy names (7 kinds) -> 400 JSON, DEV/policy unchanged"
[ "$(status POST /api/policy -H 'Origin: http://evil.example.com' --data-binary strict)" = 403 ] \
    && [ "$(cat "$DEV/policy")" = standard ] || fail "cross-origin POST must be refused"
ok "POST /api/policy from a foreign Origin -> 403, unchanged"
[ "$(status POST /api/policy -H "Origin: http://127.0.0.1:$PORT" --data-binary strict)" = 200 ] \
    && [ "$(cat "$DEV/policy")" = strict ] || fail "same-origin POST must work"
ok "POST /api/policy from the dashboard's own Origin -> 200"
[ "$(status POST /api/stats --data-binary x)" = 405 ] || fail "POST /api/stats"
[ "$(status DELETE /api/policy)" = 405 ] || fail "DELETE /api/policy"
[ "$(status PUT /index.html --data-binary x)" = 405 ] || fail "PUT /index.html"
ok "wrong methods -> 405"

# -------------------------------------------------------- path traversal
for path in '/../../../../etc/passwd' '/%2e%2e/%2e%2e/%2e%2e/etc/passwd' '/..%2f..%2fprivgw_web.c' \
            '/%2e%2e%2fprivgw_web.c' '//etc/passwd' '/.hidden' '/./index.html' '/%00index.html' \
            '/index.html%00.js' '/..\\privgw_web.c' '/etc/passwd' '/clean' '/api/clean' '/api/../../etc/passwd' \
            "/$DEV/clean" '/%5c..%5cprivgw_web.c'; do
    code=$(status GET "$path")
    case $code in 400|404) ;; *) fail "GET $path gave $code" ;; esac
    if grep -q 'root:' "$WORK/body" || grep -q 'RAW-CLEAN-STREAM-MARKER' "$WORK/body" || grep -q 'privgw_web.c  -  privgw-web' "$WORK/body"; then
        fail "GET $path leaked a file"
    fi
done
ok "path traversal / dotfile / NUL / absolute-path attempts (16) -> 400/404, nothing leaked"
code=$(raw 'GET http://127.0.0.1/etc/passwd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
case $code in *" 400 "*|*" 404 "*) ;; *) fail "absolute-form target gave '$code'" ;; esac
ok "absolute-form request target -> rejected"
[ "$(status GET /escape.txt)" = 404 ] && ! grep -q 'SECRET-OUTSIDE-WWW' "$WORK/body" || fail "symlink out of www followed"
[ "$(status GET /sub/)" = 404 ] || fail "directory without index.html"
ok "symlink pointing outside www -> 404 (realpath check)"

# ------------------------------------------------------- request limits
big=$(python3 -c 'print("a" * 20000)')
code=$(status GET / -H "X-Big: $big")
[ "$code" = 431 ] || fail "20 KB header gave $code"
ok "20 KB header -> 431"
code=$(raw 'POST /api/policy HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\nstrict')
case $code in *" 413 "*) ;; *) fail "big Content-Length gave '$code'" ;; esac
ok "Content-Length 100000 -> 413"
code=$(raw 'POST /api/policy HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nstrict\r\n0\r\n\r\n')
case $code in *" 501 "*) ;; *) fail "chunked body gave '$code'" ;; esac
ok "chunked request body -> 501"
long=$(python3 -c 'print("/" + "a" * 3000)')
code=$(status GET "$long")
[ "$code" = 414 ] || fail "3 KB URL gave $code"
ok "3 KB URL -> 414"
code=$(raw 'GARBAGE\r\n\r\n')
case $code in *" 400 "*) ;; *) fail "garbage request gave '$code'" ;; esac
code=$(raw 'GET / HTTP/2.0\r\n\r\n')
case $code in *" 505 "*) ;; *) fail "HTTP/2.0 request line gave '$code'" ;; esac
ok "malformed request line -> 400, unknown HTTP version -> 505"

# --------------------------------------------------- robustness / timing
python3 -c '
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")      # never finishes the request
time.sleep(8)
' "$PORT" &
SLOW_PID=$!
PIDS="$PIDS $SLOW_PID"
sleep 0.3
start=$(date +%s)
[ "$(status GET /api/stats)" = 200 ] || fail "server blocked by a slow client"
[ $(( $(date +%s) - start )) -le 2 ] || fail "slow client delayed other requests"
ok "a stalled client does not block other requests"
curl -s -o /dev/null -o /dev/null -v --max-time 5 "http://127.0.0.1:$PORT/api/stats" "http://127.0.0.1:$PORT/api/recent" \
    2> "$WORK/ka" || fail "keep-alive requests"
grep -qi 're-using\|reusing' "$WORK/ka" || fail "HTTP/1.1 keep-alive connection was not reused"
ok "HTTP/1.1 keep-alive: second request reuses the connection"
python3 -c '
import socket, sys
for _ in range(80):                                   # more than MAX_CONNS, all dropped early
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    s.close()
' "$PORT" || fail "connection flood"
[ "$(status GET /api/config)" = 200 ] || fail "server dead after connection flood"
ok "80 connect-and-close clients: server still answers"
python3 -c 'print("{" + "\"x\":1," * 20000 + "\"y\":2}")' > "$DEV/stats.tmp" && mv "$DEV/stats.tmp" "$DEV/stats"
code=$(status GET /api/stats)
[ "$code" = 502 ] && grep -q '"error"' "$WORK/body" || fail "oversized stats gave $code"
ok "DEV/stats > 64 KB -> 502 JSON (bounded read)"
printf 'not json\n' > "$DEV/stats"
[ "$(status GET /api/stats)" = 502 ] || fail "non-JSON stats"
ok "non-JSON DEV/stats -> 502"
rm -f "$DEV/stats"
[ "$(status GET /api/stats)" = 503 ] && grep -q '"error":"gateway not running"' "$WORK/body" || fail "missing stats"
ok "DEV/stats missing -> 503 {\"error\":\"gateway not running\"}"
kill -0 "$WEB_PID" 2>/dev/null || fail "privgw-web died during the checks"
ok "privgw-web still running after all abuse checks"

# ------------------------------------------------------ missing dev folder
PORT2=$(free_port)
"$WEB_BIN" -p "$PORT2" -b 127.0.0.1 --dev "$WORK/no-such-dir" --prio 0 > "$WORK/web2.log" 2>&1 &
PIDS="$PIDS $!"
wait_http "http://127.0.0.1:$PORT2/" || fail "second privgw-web did not start"
SAVE=$PORT; PORT=$PORT2
[ "$(status GET /api/stats)" = 503 ] && grep -q 'gateway not running' "$WORK/body" || fail "no dev dir: stats"
[ "$(status GET /api/recent)" = 503 ] || fail "no dev dir: recent"
[ "$(status POST /api/policy --data-binary strict)" = 503 ] || fail "no dev dir: policy"
[ ! -e "$WORK/no-such-dir" ] || fail "privgw-web must not create the dev folder"
[ "$(status GET /)" = 200 ] || fail "no dev dir: dashboard"
PORT=$SAVE
ok "--dev missing folder -> API 503, policy not created, dashboard still served"

# ---------------------------------------------------------- bad options
"$WEB_BIN" --prio 64 >/dev/null 2>&1 && fail "--prio 64 accepted"
"$WEB_BIN" -p notaport >/dev/null 2>&1 && fail "-p notaport accepted"
"$WEB_BIN" --raw-url 'javascript:alert(1)' >/dev/null 2>&1 && fail "non-http --raw-url accepted"
"$WEB_BIN" --www "$WORK/empty" >/dev/null 2>&1 && fail "--www without index.html accepted"
"$WEB_BIN" --bogus >/dev/null 2>&1 && fail "unknown option accepted"
ok "bad options (--prio 64, bad port, bad raw URL, empty www, unknown) -> refused"

# -------------------------------------------------- UI mock end to end
MOCK_DEV="$WORK/mock"
RAWPORT=$(free_port)
python3 privgw_web/mock_state.py --dir "$MOCK_DEV" --raw-port "$RAWPORT" > "$WORK/mock.log" 2>&1 &
PIDS="$PIDS $!"
PORT3=$(free_port)
"$WEB_BIN" -p "$PORT3" -b 127.0.0.1 --dev "$MOCK_DEV" --raw-url "http://127.0.0.1:$RAWPORT/raw" --prio 0 \
    > "$WORK/web3.log" 2>&1 &
PIDS="$PIDS $!"
wait_http "http://127.0.0.1:$RAWPORT/raw" || fail "mock_state.py /raw did not start"
wait_http "http://127.0.0.1:$PORT3/" || fail "privgw-web (mock) did not start"
sleep 0.6
PORT=$PORT3
[ "$(status GET /api/stats)" = 200 ] && grep -q '"mock":true' "$WORK/body" || fail "mock stats via privgw-web"
[ "$(status GET /api/recent)" = 200 ] && grep -q '"items"' "$WORK/body" || fail "mock recent via privgw-web"
curl -s -D "$WORK/rawhead" -o "$WORK/rawbody" --max-time 3 "http://127.0.0.1:$RAWPORT/raw" || fail "mock /raw"
grep -qi '^access-control-allow-origin: \*' "$WORK/rawhead" && grep -q '"items"' "$WORK/rawbody" || fail "mock /raw CORS"
ok "mock_state.py: stats/recent through privgw-web, /raw with CORS *"
[ "$(status POST /api/policy --data-binary strict)" = 200 ] || fail "mock policy POST"
i=0
while [ $i -lt 20 ]; do
    status GET /api/stats >/dev/null
    grep -q '"policy":"strict"' "$WORK/body" && break
    sleep 0.1; i=$((i + 1))
done
grep -q '"policy":"strict"' "$WORK/body" || fail "mock did not pick up the policy change"
ok "policy POST -> DEV/policy -> mock reports policy strict"

echo "ALL CHECKS PASSED"

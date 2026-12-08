#!/bin/sh
# ---------------------------------------------------------------------------
# capture_loopback.sh - record a REAL capture with fake secrets on the laptop.
#
#   sh tests/capture_loopback.sh [output.pcap]   (default tests/datasets/real_loopback.pcap)
#
# Starts a tiny web server on 127.0.0.1:8080, records the loopback interface
# with dumpcap (pcap format, frames cut at 1514 bytes), then sends a login
# form, a Basic-auth request, a cookie, a password in a URL and a UDP syslog
# line with an e-mail and a card number. All data is fake.
# Needs: python3, curl, nc, dumpcap (Wireshark; user in the "wireshark" group).
# ---------------------------------------------------------------------------
set -eu
OUT=${1:-"$(dirname "$0")/datasets/real_loopback.pcap"}
mkdir -p "$(dirname "$OUT")"

python3 - <<'EOF' &
import http.server

class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = b"<html><body>QNX sanitizer demo: request received</body></html>"
        self.send_response(200)
        self.send_header("Set-Cookie", "session_id=7a6b5c4d3e2f1a0b; HttpOnly")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = reply
    def log_message(self, *args):
        pass

http.server.HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
EOF
SERVER_PID=$!

dumpcap -q -i lo -P -s 1514 -f "tcp port 8080 or udp port 5514" -w "$OUT" &
DUMPCAP_PID=$!
trap 'kill $SERVER_PID $DUMPCAP_PID 2>/dev/null || true' EXIT
sleep 2                                    # let the server and dumpcap start

URL=http://127.0.0.1:8080
curl -s -o /dev/null -d "username=alice&password=Secret123" "$URL/login"
curl -s -o /dev/null -u alice:Secret123 "$URL/account"
curl -s -o /dev/null -b "session_id=7a6b5c4d3e2f1a0b" "$URL/profile"
curl -s -o /dev/null "$URL/api/sync?user=bob&pwd=hunter2"
curl -s -o /dev/null -H "Authorization: Bearer fake.jwt.token" "$URL/api/orders"
printf '<14>billing: customer carol@example.com paid with card 4111 1111 1111 1111' \
    | nc -u -w1 127.0.0.1 5514 || true

sleep 1
kill -INT $DUMPCAP_PID
wait $DUMPCAP_PID 2>/dev/null || true
echo "wrote $OUT"

#!/bin/sh
# ---------------------------------------------------------------------------
# deploy.sh - laptop -> Pi: cross-compile and copy everything the Pi needs
#
#   source ~/qnx800/qnxsdp-env.sh
#   sh tools/pi/deploy.sh                    # builds with `make`, copies to qnxuser@10.0.0.1:~/privgw
#   PI=qnxuser@10.0.0.1 DEST=privgw NOBUILD=1 sh tools/pi/deploy.sh
#
# Copies binaries + dashboard + test scripts in the layout the scripts
# expect (build/, build/www/, tools/, tools/pi/), with Unix line endings
# (a script checked out on Windows with CRLF fails under QNX sh).
# Then, on the Pi:  su;  cd <home>/privgw;  sh tools/pi/pi_check.sh
# ---------------------------------------------------------------------------
PI=${PI:-qnxuser@10.0.0.1}
DEST=${DEST:-privgw}
# The QNX image's sshd needs this MAC (QNX Quick Start Target Image docs)
SSH_OPTS=${SSH_OPTS:--o MACs=hmac-sha2-256}
here=$(cd "$(dirname "$0")/../.." && pwd)
cd "$here" || exit 1

if [ -z "$NOBUILD" ]; then
    command -v qcc >/dev/null 2>&1 || { echo "deploy: qcc not found: source ~/qnx800/qnxsdp-env.sh"; exit 1; }
    make || { echo "deploy: make failed (send the FIRST error line to the team)"; exit 1; }
fi
for b in privgw privgw-sup privgw-web bench_sink cpu_hog; do
    [ -f "build/$b" ] || { echo "deploy: build/$b missing"; exit 1; }
done
if command -v file >/dev/null 2>&1 && ! file build/privgw | grep -qi aarch64; then
    echo "deploy: build/privgw is not an aarch64 binary: $(file build/privgw)"; exit 1
fi

stage=$(mktemp -d 2>/dev/null || echo /tmp/privgw_stage.$$)
mkdir -p "$stage/build/www" "$stage/tools/pi" "$stage/results" "$stage/out" "$stage/tests/datasets"
# Binaries go over as NAME.new and are renamed on the Pi afterwards: QNX
# refuses to overwrite the file of a running program ("dest open: Failure"
# while the demo runs), but renaming over it is fine.
BINS="privgw privgw-sup privgw-web bench_sink cpu_hog"
for b in $BINS; do cp "build/$b" "$stage/build/$b.new"; done
cp -R privgw_web/www/. "$stage/build/www/"
for f in tools/at5_latency.sh tools/at6_fault_test.sh tools/at8_resmgr_test.sh tools/at9_soak.sh tools/pi/*.sh \
         tools/can_rules.example; do
    tr -d '\r' < "$f" > "$stage/$f"
done
# CAN self-test traffic (MODE=selftest in tools/pi/can_up.sh) and its manifest
for f in tests/datasets/can_bench.slcan tests/datasets/can_bench.jsonl; do
    [ -f "$f" ] && tr -d '\r' < "$f" > "$stage/$f"
done
chmod +x "$stage"/build/* "$stage"/tools/*.sh "$stage"/tools/pi/*.sh 2>/dev/null
find "$stage/build/www" -type f -exec chmod -x {} + 2>/dev/null

echo "deploy: copying to $PI:$DEST ..."
ssh $SSH_OPTS "$PI" "mkdir -p $DEST" || { echo "deploy: ssh failed (check the cable, the address, and: ssh $SSH_OPTS $PI)"; exit 1; }
# Newer OpenSSH scp talks SFTP; fall back to the legacy protocol (-O) if the
# image has no sftp-server.
if ! scp $SSH_OPTS -rp "$stage"/* "$PI:$DEST/" 2>/dev/null; then
    scp $SSH_OPTS -O -rp "$stage"/* "$PI:$DEST/" || { echo "deploy: scp failed"; exit 1; }
fi
rm -rf "$stage"
ssh $SSH_OPTS "$PI" "cd $DEST/build && for b in $BINS; do mv -f \$b.new \$b || exit 1; done" \
    || { echo "deploy: renaming the new binaries on the Pi failed"; exit 1; }
echo "deploy: binaries replaced (restart the demo to run the new ones: demo_down.sh, demo_up.sh)"
echo "deploy: done. On the Pi:  su  ->  cd \$(eval echo ~qnxuser)/$DEST  ->  sh tools/pi/pi_check.sh"

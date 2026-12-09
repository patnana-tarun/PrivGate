#!/bin/sh
# ---------------------------------------------------------------------------
# golden.sh : expected replay outputs of privgw (AT-1 "output matches the
# expected files")
#
#   tools/golden.sh --check    replay every dataset x policy, compare the
#                              sha256 of each clean pcap with tests/golden/
#   tools/golden.sh --update   re-create tests/golden/replay.sha256 (after an
#                              intended change of the rules / ML model)
#   PRIVGW=build/host/privgw   binary to use (default; built by make host)
#
# The output of a replay is deterministic (timestamps come from the input,
# file names are not hashed), so the same build gives the same hashes on
# Linux and QNX. tests/golden/replay.sha256 also records the model name so a
# mismatch after a model change is easy to explain.
# Exit status: 0 = all match (or updated), 1 = mismatch, 2 = usage / error.
# ---------------------------------------------------------------------------
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 2
PRIVGW=${PRIVGW:-build/host/privgw}
GOLDEN=tests/golden/replay.sha256
TMP=${GOLDEN_TMP:-build/golden_tmp}
MODE=${1:-}

case "$MODE" in
--check|--update) ;;
*) echo "usage: tools/golden.sh --check | --update   (PRIVGW=path/to/privgw)"; exit 2 ;;
esac
[ -x "$PRIVGW" ] || { echo "golden: $PRIVGW not found (make host)"; exit 2; }
command -v sha256sum > /dev/null || { echo "golden: sha256sum missing"; exit 2; }

rm -rf "$TMP"
mkdir -p "$TMP" tests/golden || exit 2
NEW="$TMP/replay.sha256"
model=$("$PRIVGW" -r tests/sample.pcap -o "$TMP/model" --state-dir none 2>/dev/null |
        sed -n 's/^\[privgw\] model: //p')
echo "# privgw replay outputs: sha256  dataset.policy   (model: ${model:-unknown})" > "$NEW"

for pcap in tests/sample.pcap tests/datasets/*.pcap; do
    name=$(basename "$pcap" .pcap)
    case "$name" in can_*) continue ;; esac   # CAN: tests/test_can_stream.sh
    for policy in lenient standard strict; do
        out="$TMP/$name.$policy"
        mkdir -p "$out"
        if ! "$PRIVGW" -q -r "$pcap" -o "$out" --policy "$policy" -s 1G \
                --state-dir none > "$out.log" 2>&1; then
            echo "golden: privgw failed on $name/$policy (see $out.log)"
            exit 2
        fi
        file=$(ls "$out"/privgw-*.pcap 2>/dev/null | head -1)
        [ -n "$file" ] || { echo "golden: no output for $name/$policy"; exit 2; }
        echo "$(sha256sum < "$file" | cut -d' ' -f1)  $name.$policy" >> "$NEW"
    done
done

if [ "$MODE" = "--update" ]; then
    cp "$NEW" "$GOLDEN" || exit 2
    echo "golden: wrote $GOLDEN ($(grep -vc '^#' "$GOLDEN") outputs, model ${model:-unknown})"
    exit 0
fi

[ -f "$GOLDEN" ] || { echo "golden: $GOLDEN missing; run tools/golden.sh --update"; exit 2; }
bad=0
while read -r hash key; do
    case "$hash" in \#*|"") continue ;; esac
    want=$(awk -v k="$key" '$2 == k { print $1 }' "$GOLDEN")
    if [ -z "$want" ]; then
        echo "  NEW      $key (not in $GOLDEN)"; bad=1
    elif [ "$want" != "$hash" ]; then
        echo "  CHANGED  $key"; bad=1
    fi
done < "$NEW"
echo "golden: expected $(head -1 "$GOLDEN" | sed 's/.*(model: //; s/)$//'), built ${model:-unknown}"
if [ $bad -eq 0 ]; then
    echo "golden: ALL $(grep -vc '^#' "$NEW") OUTPUTS MATCH"
    exit 0
fi
echo "golden: MISMATCH. If the rules/ML change was intended: tools/golden.sh --update"
echo "        (outputs to inspect: $TMP/<dataset>.<policy>/)"
exit 1

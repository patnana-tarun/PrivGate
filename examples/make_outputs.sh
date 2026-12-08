#!/bin/sh
# ---------------------------------------------------------------------------
# make_outputs.sh - re-create output_masked.pcap, output_stripped.pcap and
# laptop_run.txt in every example folder.
#
#   sh examples/make_outputs.sh        (run from the repository root)
#
# It uses build/test_pipeline, the laptop build of the server's 3 layer
# threads and sanitizer (made by "make host-test"). This is the same packet
# code that runs on the Raspberry Pi, so the two output files are byte for
# byte what pkt_client writes on the Pi for the same arguments.
# Needs only gcc and make (no QNX, no Pi).
# ---------------------------------------------------------------------------
set -eu
cd "$(dirname "$0")/.."

if [ ! -x build/test_pipeline ]; then
    make host-test >/dev/null
fi

# folder | capture file in it | packet shown in full | IP checksums to break
while IFS='|' read -r folder capture packet faults; do
    [ -z "$folder" ] && continue
    dir="examples/$folder"
    build/test_pipeline "$dir/$capture" "$packet" "$faults" > "$dir/laptop_run.txt" 2>&1
    cp /tmp/test_stripped.pcap "$dir/output_stripped.pcap"
    cp /tmp/test_masked.pcap   "$dir/output_masked.pcap"
    printf '%-26s %s\n' "$folder" "$(grep -E '^\[test\] (frames|ALL|SOME)' "$dir/laptop_run.txt" | tr '\n' ' ')"
done <<'EOF'
01_real_capture_dns|input.pcap|7|3
02_first_login_sample|sample.pcap|2|0
03_every_kind_of_secret|secrets.pcap|10|0
04_broken_packets|malformed.pcap|12|0
05_bulk_1500_frames|bulk.pcap|251|0
06_real_loopback_curl|real_loopback.pcap|4|0
07_web_login|web_login.pcap|26|0
08_demo_shop_11_cases|web_demo.pcap|52|0
09_store_visit|web_store.pcap|158|0
10_store_edge_cases|web_store_edges.pcap|49|0
EOF

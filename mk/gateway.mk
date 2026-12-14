# ---------------------------------------------------------------------------
# mk/gateway.mk : privgw, the PrivGate streaming gateway (pkt_gateway/src)
#
#   make                    QNX build:   build/privgw
#   make host               Linux build: build/host/privgw
#   make host-test-stream   replay every pcap x every policy (tests/test_stream.sh)
#   make host-test-lat      pg_lat percentiles vs. a sorted reference
#   tools/golden.sh --check|--update   AT-1 expected outputs (tests/golden/)
# ---------------------------------------------------------------------------
GW_DIR      := pkt_gateway/src
GW_CORE_SRC := $(GW_DIR)/privgw.c $(GW_DIR)/gw_pipeline.c $(GW_DIR)/gw_state.c \
               $(GW_DIR)/pcap_roll.c $(GW_DIR)/capture_replay.c \
               $(GW_DIR)/capture_linux.c $(GW_DIR)/capture_bpf.c \
               $(GW_DIR)/capture_can.c $(GW_DIR)/capture_socketcan.c \
               $(GW_DIR)/capture_qnxcan.c $(GW_DIR)/capture_mcp2515.c
# Service modules (QNX-services work package) if present; weak stubs otherwise.
GW_SVC_SRC  := $(wildcard $(GW_DIR)/resmgr_qnx.c) $(wildcard $(GW_DIR)/heartbeat_client.c) \
               $(GW_DIR)/svc_stubs.c
GW_SRC      := $(GW_CORE_SRC) $(GW_SVC_SRC)
GW_HDR      := $(wildcard $(GW_DIR)/*.h)

HOST_BINS  += $(HOST_BUILD)/privgw
QNX_BINS   += $(BUILD_DIR)/privgw
HOST_TESTS += host-test-stream host-test-lat host-test-ignore
TSAN_TESTS += host-test-stream

.PHONY: host-test-stream host-test-lat host-test-ignore

$(HOST_BUILD)/privgw: $(GW_SRC) $(GW_HDR) $(PG_COMMON_SRC) $(PG_COMMON_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ $(GW_SRC) $(PG_COMMON_SRC) $(HOST_LIBS)

$(BUILD_DIR)/privgw: $(GW_SRC) $(GW_HDR) $(PG_COMMON_SRC) $(PG_COMMON_HDR) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(GW_SRC) $(PG_COMMON_SRC) $(QNX_LIBS)

host-test-stream: $(HOST_BUILD)/privgw
	sh tests/test_stream.sh $(HOST_BUILD)/privgw $(HOST_BUILD)/stream_test

# --ignore-ports and policy restore after a supervisor restart (found on the Pi)
host-test-ignore: $(HOST_BUILD)/privgw
	sh tests/test_ignore_restore.sh $(HOST_BUILD)

host-test-lat: | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $(HOST_BUILD)/test_lat tests/test_lat.c common/pg_lat.c $(HOST_LIBS)
	$(HOST_BUILD)/test_lat

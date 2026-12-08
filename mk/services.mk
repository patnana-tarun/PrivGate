# ---------------------------------------------------------------------------
# mk/services.mk - QNX-native services and test-bench tools
#   privgw-sup   supervisor (privgw_sup/src/supervisor.c)
#   cpu_hog      CPU load at a chosen priority (AT-5)
#   bench_sink   TCP/UDP sink for the simulator's traffic
#   fake_gw      stand-in gateway for testing the supervisor
# The gateway (mk/gateway.mk) links pkt_gateway/src/resmgr_qnx.c and
# heartbeat_client.c into privgw itself.
# ---------------------------------------------------------------------------
SUP_SRC      := privgw_sup/src/supervisor.c
SUP_HDR      := privgw_sup/src/privgw_hb.h
HB_SRC       := pkt_gateway/src/heartbeat_client.c
HB_HDR       := pkt_gateway/src/gw_api.h $(SUP_HDR)
FAKE_GW_SRC  := tools/fake_gw.c $(HB_SRC)

HOST_BINS  += $(HOST_BUILD)/privgw-sup $(HOST_BUILD)/cpu_hog \
              $(HOST_BUILD)/bench_sink $(HOST_BUILD)/fake_gw
QNX_BINS   += $(BUILD_DIR)/privgw-sup $(BUILD_DIR)/cpu_hog \
              $(BUILD_DIR)/bench_sink $(BUILD_DIR)/fake_gw
HOST_TESTS += host-test-supervisor

.PHONY: host-test-supervisor

# ---- host (Linux) ----
$(HOST_BUILD)/privgw-sup: $(SUP_SRC) $(SUP_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ $(SUP_SRC) $(HOST_LIBS)

$(HOST_BUILD)/fake_gw: $(FAKE_GW_SRC) $(HB_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ $(FAKE_GW_SRC) $(HOST_LIBS)

$(HOST_BUILD)/cpu_hog: tools/cpu_hog.c | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tools/cpu_hog.c $(HOST_LIBS)

$(HOST_BUILD)/bench_sink: tools/bench_sink.c | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tools/bench_sink.c $(HOST_LIBS)

# Restart on exit / crash / kill -9 (10x) / kill -STOP hang (10x), CSV rows.
host-test-supervisor: $(HOST_BUILD)/privgw-sup $(HOST_BUILD)/fake_gw
	sh tests/test_supervisor.sh $(HOST_BUILD)

# ---- QNX (Raspberry Pi) ----
$(BUILD_DIR)/privgw-sup: $(SUP_SRC) $(SUP_HDR) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(SUP_SRC) $(QNX_LIBS)

$(BUILD_DIR)/fake_gw: $(FAKE_GW_SRC) $(HB_HDR) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(FAKE_GW_SRC) $(QNX_LIBS)

$(BUILD_DIR)/cpu_hog: tools/cpu_hog.c | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ tools/cpu_hog.c $(QNX_LIBS)

$(BUILD_DIR)/bench_sink: tools/bench_sink.c | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ tools/bench_sink.c $(QNX_LIBS)

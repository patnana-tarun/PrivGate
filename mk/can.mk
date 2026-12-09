# ---------------------------------------------------------------------------
# mk/can.mk - PrivGate CAN tests (common/pg_can.c, capture_can/mcp2515 math)
#   make host-test-can       -> build/host/test_can (unit + fuzz, CAN_FUZZ_ITERS)
#                               + tests/test_can_stream.sh (replay x policy,
#                               leak check, live slcan on a pty, vcan0 if up)
#   make can-data            regenerate tests/datasets/can_*.pcap/.jsonl/.slcan
# ---------------------------------------------------------------------------
CAN_FUZZ_ITERS ?= 200000
CAN_PYTHON     ?= python3
CAN_CAP_SRC    := $(addprefix pkt_gateway/src/,capture_can.c capture_socketcan.c \
                    capture_qnxcan.c capture_mcp2515.c)

# ThreadSanitizer cannot map its shadow memory with high ASLR entropy: run
# the unit test without ASLR where setarch allows it (as test_stream.sh does).
CAN_NOASLR     := $(shell setarch $$(uname -m) -R true 2>/dev/null && echo setarch $$(uname -m) -R)

HOST_TESTS += host-test-can
TSAN_TESTS += host-test-can

.PHONY: host-test-can can-data

$(HOST_BUILD)/test_can: tests/test_can.c $(CAN_CAP_SRC) pkt_gateway/src/mcp2515.h \
		pkt_gateway/src/capture.h $(PG_COMMON_SRC) $(PG_COMMON_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tests/test_can.c $(CAN_CAP_SRC) $(PG_COMMON_SRC) $(HOST_LIBS)

host-test-can: $(HOST_BUILD)/test_can $(HOST_BUILD)/privgw
	$(CAN_NOASLR) $(HOST_BUILD)/test_can $(CAN_FUZZ_ITERS)
	sh tests/test_can_stream.sh $(HOST_BUILD)/privgw $(HOST_BUILD)/can_test

can-data:
	$(CAN_PYTHON) tests/gen_can_datasets.py

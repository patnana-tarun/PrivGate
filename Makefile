# ---------------------------------------------------------------------------
# Makefile for PrivGate (built on the QNX Packet Sanitizer)
#
#   source ~/qnx800/qnxsdp-env.sh     # optional: puts qcc on PATH
#   make                              # QNX build for the Raspberry Pi (aarch64le):
#                                     #   build/privgw, build/privgw-sup,
#                                     #   build/privgw-web, build/cpu_hog, ...
#                                     #   + the original pkt_server/client/monitor
#   make host                         # same programs built for Linux (gcc)
#   make host-test                    # every Linux test (no QNX, no Pi needed)
#   make sanitize-test                # the same tests under ASan + UBSan
#   make tsan-test                    # threaded tests under ThreadSanitizer
#   make examples                     # re-create the outputs in examples/
#   make clean
#
# Each work package adds its targets in mk/*.mk (included below):
#   QNX_BINS    programs cross-compiled by `make`
#   HOST_BINS   programs built by `make host`
#   HOST_TESTS  phony targets run by `make host-test`
# ---------------------------------------------------------------------------
# Momentics builds without qnxsdp-env.sh, so fall back to the SDP install:
# the first of these folders that exists (or: make QNX_BASE=/path/to/sdp).
QNX_BASE   ?= $(firstword $(wildcard $(HOME)/qnx800 $(HOME)/qnx/qnx800 $(HOME)/qnx/qnx805) $(HOME)/qnx800)
ifeq ($(strip $(QNX_HOST)),)
export QNX_HOST   := $(QNX_BASE)/host/linux/x86_64
export QNX_TARGET := $(QNX_BASE)/target/qnx
export PATH       := $(QNX_HOST)/usr/bin:$(QNX_BASE)/host/common/bin:$(PATH)
endif

QCC        ?= qcc
QNX_TARGET_VARIANT ?= gcc_ntoaarch64le     # Raspberry Pi 4/5 (use gcc_ntox86_64 for x86 / QEMU)
QCC_FLAGS  := -V$(strip $(QNX_TARGET_VARIANT)) -Wall -O2
QNX_LIBS   := -lsocket -lm
BUILD_DIR  := build

# ---- host (Linux) toolchain ----
HOST_CC     ?= gcc
HOST_BUILD  := $(BUILD_DIR)/host
HOST_CFLAGS ?= -std=gnu11 -Wall -Wextra -O2 -g -pthread
HOST_LIBS   := -lm
SAN_FLAGS   := -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
TSAN_FLAGS  := -fsanitize=thread

# ---- original batch mode (unchanged) ----
COMMON_SRC := common/pkt_layers.c common/pkt_stats.c
SERVER_SRC := pkt_server/src/server.c pkt_server/src/layer_pipeline.c $(COMMON_SRC)
CLIENT_SRC := pkt_client/src/client.c pkt_client/src/pcap_batch.c $(COMMON_SRC)
MONITOR_SRC := pkt_monitor/src/monitor.c common/pkt_stats.c
HEADERS    := common/pkt_common.h common/pkt_layers.h common/pkt_stats.h \
              pkt_server/src/layer_pipeline.h pkt_client/src/pcap_batch.h

# ---- PrivGate shared code: every common/pg_*.c file ----
PG_COMMON_SRC := $(sort $(wildcard common/pg_*.c)) common/pkt_layers.c
PG_COMMON_HDR := $(wildcard common/pg_*.h) common/pkt_layers.h common/pkt_common.h

QNX_BINS   := $(BUILD_DIR)/pkt_server $(BUILD_DIR)/pkt_client $(BUILD_DIR)/pkt_monitor
HOST_BINS  :=
HOST_TESTS := host-test-batch

.PHONY: all host clean host-test host-test-batch sanitize-test tsan-test examples

# Default target must be defined before the fragments add to QNX_BINS.
all: qnx-all

-include $(sort $(wildcard mk/*.mk))

.PHONY: qnx-all
qnx-all: $(QNX_BINS)

host: $(HOST_BINS)

$(BUILD_DIR) $(HOST_BUILD):
	mkdir -p $@

$(BUILD_DIR)/pkt_server: $(SERVER_SRC) $(HEADERS) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(SERVER_SRC)

$(BUILD_DIR)/pkt_client: $(CLIENT_SRC) $(HEADERS) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(CLIENT_SRC)

$(BUILD_DIR)/pkt_monitor: $(MONITOR_SRC) $(HEADERS) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(MONITOR_SRC)

# Original laptop tests of the batch sanitizer: the three layer threads
# and the shared-memory statistics between processes.
host-test-batch: | $(BUILD_DIR)
	$(HOST_CC) -std=gnu11 -Wall -Wextra -O2 -pthread -o $(BUILD_DIR)/test_pipeline \
	    tests/test_pipeline.c pkt_server/src/layer_pipeline.c \
	    pkt_client/src/pcap_batch.c $(COMMON_SRC)
	$(BUILD_DIR)/test_pipeline tests/sample.pcap 2 3
	$(HOST_CC) -std=gnu11 -Wall -Wextra -O2 -pthread -o $(BUILD_DIR)/test_stats \
	    tests/test_stats.c common/pkt_stats.c
	$(BUILD_DIR)/test_stats

host-test: $(HOST_TESTS)
	@echo "[host-test] ALL TEST TARGETS PASSED: $(HOST_TESTS)"

# Rebuild everything with sanitizers into a separate folder and run the tests.
sanitize-test:
	$(MAKE) HOST_BUILD=$(BUILD_DIR)/host-asan HOST_CFLAGS="-std=gnu11 -Wall -Wextra -O1 -g -pthread $(SAN_FLAGS)" host-test

tsan-test:
	$(MAKE) HOST_BUILD=$(BUILD_DIR)/host-tsan HOST_CFLAGS="-std=gnu11 -Wall -Wextra -O1 -g -pthread $(TSAN_FLAGS)" $(TSAN_TESTS)

# Re-creates output_masked.pcap, output_stripped.pcap and laptop_run.txt in
# every examples/ folder with the laptop build of the packet code.
examples: host-test-batch
	sh examples/make_outputs.sh

clean:
	rm -rf $(BUILD_DIR)

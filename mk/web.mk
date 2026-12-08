# ---------------------------------------------------------------------------
# mk/web.mk - privgw-web (dashboard server) and its test.
#   make                  -> build/privgw-web          (QNX, aarch64le)
#   make host             -> build/host/privgw-web     (Linux)
#   make host-test-web    -> tests/test_web.sh against the Linux build
# Copy privgw_web/www/ next to the binary on the Pi (see privgw_web/README.md).
# ---------------------------------------------------------------------------
WEB_SRC := privgw_web/privgw_web.c

QNX_BINS   += $(BUILD_DIR)/privgw-web
HOST_BINS  += $(HOST_BUILD)/privgw-web
HOST_TESTS += host-test-web

.PHONY: host-test-web

$(BUILD_DIR)/privgw-web: $(WEB_SRC) | $(BUILD_DIR)
	$(QCC) $(QCC_FLAGS) -o $@ $(WEB_SRC) $(QNX_LIBS)

$(HOST_BUILD)/privgw-web: $(WEB_SRC) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ $(WEB_SRC) $(HOST_LIBS)

host-test-web: $(HOST_BUILD)/privgw-web
	WEB_BIN=$(HOST_BUILD)/privgw-web sh tests/test_web.sh

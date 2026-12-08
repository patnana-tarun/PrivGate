# ---------------------------------------------------------------------------
# mk/e2e.mk : end-to-end privacy tests and canary datasets (tools/, tests/)
#
#   make host-test-e2e   replay tests/datasets/canary_*.pcap through privgw
#                        under every policy + tools/check_leaks.py (AT-3/AT-4)
#   make canary-data     regenerate tests/datasets/canary_*.pcap + .jsonl
# host-test-e2e joins HOST_TESTS once the gateway source exists.
# ---------------------------------------------------------------------------
E2E_PYTHON ?= python3

.PHONY: host-test-e2e canary-data

ifneq ($(wildcard pkt_gateway/src/privgw.c),)
HOST_TESTS += host-test-e2e
endif

host-test-e2e: $(HOST_BUILD)/privgw
	PYTHON=$(E2E_PYTHON) bash tests/test_e2e.sh $(HOST_BUILD)/privgw

canary-data:
	$(E2E_PYTHON) tools/gen_canary_pcaps.py --out-dir tests/datasets

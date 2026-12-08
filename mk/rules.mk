# ---------------------------------------------------------------------------
# mk/rules.mk - PrivGate rules engine tests (common/pg_rules*.c, pg_policy.c)
#   make host-test-rules   -> build/host/test_rules  (table, splits, MQTT, TLS, ML)
#   make host-test-fuzz    -> build/host/fuzz_rules  (RULES_FUZZ_ITERS mutations)
# libFuzzer (CI, clang):
#   clang -DPG_LIBFUZZER -fsanitize=fuzzer,address,undefined -Icommon \
#         tests/fuzz_rules.c common/pg_*.c -lm -o fuzz_rules_lf
# ---------------------------------------------------------------------------
RULES_FUZZ_ITERS ?= 200000

HOST_TESTS += host-test-rules host-test-fuzz

.PHONY: host-test-rules host-test-fuzz

$(HOST_BUILD)/test_rules: tests/test_rules.c $(PG_COMMON_SRC) $(PG_COMMON_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tests/test_rules.c $(PG_COMMON_SRC) $(HOST_LIBS)

$(HOST_BUILD)/fuzz_rules: tests/fuzz_rules.c $(PG_COMMON_SRC) $(PG_COMMON_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tests/fuzz_rules.c $(PG_COMMON_SRC) $(HOST_LIBS)

host-test-rules: $(HOST_BUILD)/test_rules
	$(HOST_BUILD)/test_rules

host-test-fuzz: $(HOST_BUILD)/fuzz_rules
	$(HOST_BUILD)/fuzz_rules $(RULES_FUZZ_ITERS)

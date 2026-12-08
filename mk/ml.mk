# ---------------------------------------------------------------------------
# mk/ml.mk  -  PrivGate on-device secret detector (FR-9, AT-7)
#
#   make host-test-ml     C vs Python parity on 10,000 generated samples +
#                         ns per pg_ml_score() call (part of `make host-test`;
#                         needs only the system python3, no venv)
#   make ml-train         retrain + re-export common/pg_model_gen.c/.h,
#                         tools/ml/model.json and results/ml/* (needs .venv
#                         with scikit-learn; NOT part of host-test)
#   make ml-eval-public   out-of-domain benchmark on CredData (downloads into
#                         the ignored folder tools/ml/data_ext/)
#
# common/pg_ml.c and common/pg_model_gen.c are also in PG_COMMON_SRC (every
# common/pg_*.c), so every PrivGate program links the model automatically.
# ---------------------------------------------------------------------------
ML_PYTHON   ?= python3
ML_VENV_PY  ?= .venv/bin/python
ML_PY_SRC   := tools/ml/features.py tools/ml/gen_data.py tools/ml/make_parity.py \
               tools/ml/model.json
ML_C_SRC    := common/pg_ml.c common/pg_model_gen.c
ML_C_HDR    := common/pg_ml.h common/pg_model_gen.h
ML_PARITY   := $(HOST_BUILD)/ml_parity.tsv

HOST_TESTS  += host-test-ml

.PHONY: host-test-ml ml-train ml-eval-public

# Python side of the parity test: generated samples + Python probabilities.
$(ML_PARITY): $(ML_PY_SRC) | $(HOST_BUILD)
	$(ML_PYTHON) tools/ml/make_parity.py $@ 10000

# The detector alone (pg_ml.c + pg_model_gen.c) must build and link.
$(HOST_BUILD)/test_ml_parity: tests/test_ml_parity.c $(ML_C_SRC) $(ML_C_HDR) | $(HOST_BUILD)
	$(HOST_CC) $(HOST_CFLAGS) -o $@ tests/test_ml_parity.c $(ML_C_SRC) $(HOST_LIBS)

host-test-ml: $(HOST_BUILD)/test_ml_parity $(ML_PARITY)
	$(HOST_BUILD)/test_ml_parity $(ML_PARITY)

# Train, evaluate (incl. the final held-out families) and export the model.
ml-train:
	$(ML_VENV_PY) tools/ml/train_detector.py --final

ml-eval-public:
	$(ML_VENV_PY) tools/ml/eval_public.py

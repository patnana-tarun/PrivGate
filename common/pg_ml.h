/*
 * pg_ml.h
 * ----------------------------------------------------------------------------
 * PrivGate on-device secret detector (FR-9).
 *
 * The rules engine finds key/value pairs (form fields, JSON members, HTTP
 * headers, MQTT fields, bare long tokens). Every value the rules did NOT
 * mask is given to pg_ml_score(); the policy decides whether a score above
 * the threshold is masked (standard, strict) or only flagged (lenient).
 *
 * The model is a small classifier trained in Python
 * (tools/ml/train_detector.py) and exported as plain C (pg_model_gen.c), so
 * there is no ML runtime on the target. Python and C compute the SAME
 * features (tools/ml/features.py <-> pg_ml.c); tests/test_ml_parity.c proves
 * both give the same decision on 10,000 samples.
 *
 * Pure C99, no allocation, no OS calls.
 * ----------------------------------------------------------------------------
 */
#ifndef PG_ML_H
#define PG_ML_H

#include <stdint.h>

#define PG_ML_MAX_FEATURES   48
#define PG_ML_MIN_VALUE_LEN   8u   /* shorter values are never scored        */
#define PG_ML_MAX_VALUE_LEN 512u   /* longer values: only the first 512 used  */

/* Number of features the exported model uses, and their names (published
 * in docs/ML_MODEL.md, NFR-8). */
int         pg_ml_num_features(void);
const char *pg_ml_feature_name(int index);

/* Cheap pre-filter: 1 if the value is worth scoring (length >= 8 and not
 * plainly a number / boolean / null). */
int    pg_ml_should_score(const uint8_t *value, uint32_t value_len);

/* Compute the feature vector. key may be NULL / key_len 0 (bare token).
 * out must hold PG_ML_MAX_FEATURES doubles. Returns the feature count. */
int    pg_ml_features(const uint8_t *key, uint32_t key_len,
                      const uint8_t *value, uint32_t value_len, double *out);

/* Model probability (0..1) that the value is a secret / personal datum. */
double pg_ml_predict(const double *features);

/* pg_ml_features + pg_ml_predict. */
double pg_ml_score(const uint8_t *key, uint32_t key_len,
                   const uint8_t *value, uint32_t value_len);

/* Identifier of the exported model, e.g. "logreg-v3 (24 features)". */
const char *pg_ml_model_name(void);

#endif /* PG_ML_H */

/*
 * test_ml_parity.c  -  C vs Python parity of the secret detector (AT-7)
 *
 *   build/host/test_ml_parity build/host/ml_parity.tsv
 *
 * The file is written by tools/ml/make_parity.py (system python3, stdlib
 * only) from features.py + model.json. For every sample the C detector
 * (pg_ml.c + pg_model_gen.c) must give
 *   1. the same pg_ml_should_score() answer,
 *   2. |p_C - p_Python| < 1e-9,
 *   3. the same decision at both policy thresholds (0.30 strict, 0.50
 *      standard): 100 % agreement required.
 * It also checks the feature names / model name against the file header,
 * a few plain sanity cases, and benchmarks one pg_ml_score() call
 * (median and p99 of single timed calls incl. ~20 ns timer cost, plus the
 * mean of untimed back-to-back calls).
 * Prints one summary line; exit code 0 = pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include "../common/pg_ml.h"

#define MAX_SAMPLES  20000
#define MAX_BYTES    4096
#define LINE_MAX_LEN (4 * MAX_BYTES + 256)
#define BENCH_REPS   5

typedef struct {
    uint8_t  key[MAX_BYTES];
    uint32_t key_len;
    int      key_null;
    uint8_t  val[MAX_BYTES];
    uint32_t val_len;
    int      should;
    double   p_py;
} sample_t;

static sample_t samples[MAX_SAMPLES];
static double   times_ns[MAX_SAMPLES * BENCH_REPS];
static int      failures;

/* Print one check result and count failures. */
static void check(int condition, const char *what)
{
    printf("[ml-parity] %-58s %s\n", what, condition ? "OK" : "FAIL");
    failures += !condition;
}

/* Decode a hex field ('.' = empty) into out; returns length or -1. */
static int hex_decode(const char *s, uint8_t *out, uint32_t cap)
{
    if (strcmp(s, ".") == 0) {
        return 0;
    }
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > cap) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int b;
        if (sscanf(s + 2 * i, "%2x", &b) != 1) {
            return -1;
        }
        out[i] = (uint8_t)b;
    }
    return (int)(n / 2);
}

/* Monotonic clock in nanoseconds. */
static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

/* qsort comparator for doubles. */
static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Score helper for the sanity cases. */
static double score_str(const char *key, const char *val)
{
    return pg_ml_score((const uint8_t *)key, key ? (uint32_t)strlen(key) : 0,
                       (const uint8_t *)val, (uint32_t)strlen(val));
}

/* Plain cases that must hold for any acceptable model (invented values). */
static void sanity_checks(void)
{
    double f[PG_ML_MAX_FEATURES];
    check(pg_ml_num_features() > 0 && pg_ml_num_features() <= PG_ML_MAX_FEATURES,
          "feature count within PG_ML_MAX_FEATURES");
    check(pg_ml_features(NULL, 0, NULL, 0, f) == pg_ml_num_features(),
          "NULL key and NULL value accepted");
    check(!pg_ml_should_score((const uint8_t *)"1234567", 7), "7-byte value not scored");
    check(!pg_ml_should_score((const uint8_t *)"-12345.678", 10), "plain number not scored");
    check(pg_ml_should_score((const uint8_t *)"north-east", 10), "word value is scored");
    check(score_str("request_id", "6f1c2a9e-4b7d-4e21-9c3a-0d8e5f7b1a24") < 0.30,
          "UUID request id below strict threshold");
    check(score_str("ts", "2026-12-11T10:15:00.123Z") < 0.30,
          "ISO-8601 timestamp below strict threshold");
    check(score_str("compass", "heading north-east") < 0.30,
          "compass words below strict threshold");
    check(score_str("device", "bench-07") < 0.50 && score_str(NULL, "bench-07") < 0.50,
          "device name bench-07 below standard threshold");
    check(score_str("host", "ecu-front-2") < 0.50, "host name ecu-front-2 below standard threshold");
    check(score_str("diag_blob", "q8Zr2LmX7vKp0TbN4yWc9HsD6fGj1RaE3uQi5oPl") >= 0.50,
          "40-char random token at/above standard threshold");
    check(score_str(NULL, "pgk-Vx93kLq0ZtR7mNw2YbC8dFh4") >= 0.50,
          "invented prefixed key at/above standard threshold");
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "build/host/ml_parity.tsv";
    static char line[LINE_MAX_LEN];
    char model_hdr[256] = "", features_hdr[2048] = "";
    double thr[2] = {0.30, 0.50};
    int n = 0, bad_lines = 0;

    FILE *fh = fopen(path, "r");
    if (fh == NULL) {
        fprintf(stderr, "[ml-parity] cannot open %s (run tools/ml/make_parity.py)\n", path);
        return 1;
    }
    while (fgets(line, sizeof(line), fh) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#') {
            if (strncmp(line, "# model ", 8) == 0) {
                snprintf(model_hdr, sizeof(model_hdr), "%.*s", (int)sizeof(model_hdr) - 1, line + 8);
            } else if (strncmp(line, "# features ", 11) == 0) {
                snprintf(features_hdr, sizeof(features_hdr), "%.*s", (int)sizeof(features_hdr) - 1, line + 11);
            } else if (strncmp(line, "# thresholds ", 13) == 0) {
                sscanf(line + 13, "%lf %lf", &thr[0], &thr[1]);
            }
            continue;
        }
        if (n >= MAX_SAMPLES) {
            break;
        }
        char *f_key = strtok(line, "\t");
        char *f_val = strtok(NULL, "\t");
        char *f_should = strtok(NULL, "\t");
        char *f_p = strtok(NULL, "\t");
        sample_t *s = &samples[n];
        if (!f_key || !f_val || !f_should || !f_p) {
            bad_lines++;
            continue;
        }
        s->key_null = strcmp(f_key, "-") == 0;
        int kl = s->key_null ? 0 : hex_decode(f_key, s->key, MAX_BYTES);
        int vl = hex_decode(f_val, s->val, MAX_BYTES);
        if (kl < 0 || vl < 0) {
            bad_lines++;
            continue;
        }
        s->key_len = (uint32_t)kl;
        s->val_len = (uint32_t)vl;
        s->should = atoi(f_should);
        s->p_py = strtod(f_p, NULL);
        n++;
    }
    fclose(fh);

    /* header: names and model must be the ones compiled in */
    char names[2048];
    size_t off = 0;
    names[0] = '\0';
    for (int i = 0; i < pg_ml_num_features(); i++) {
        off += (size_t)snprintf(names + off, sizeof(names) - off, "%s%s",
                                i ? "," : "", pg_ml_feature_name(i));
    }
    check(bad_lines == 0 && n >= 10000, "parity file has >= 10,000 valid samples");
    check(strcmp(names, features_hdr) == 0, "feature names: C == features.py");
    check(strcmp(model_hdr, pg_ml_model_name()) == 0, "model name: C == model.json");

    int same_should = 0, same_dec[2] = {0, 0}, scored = 0;
    double max_dp = 0.0;
    for (int i = 0; i < n; i++) {
        sample_t *s = &samples[i];
        const uint8_t *key = s->key_null ? NULL : s->key;
        double p = pg_ml_score(key, s->key_len, s->val, s->val_len);
        double dp = fabs(p - s->p_py);
        if (dp > max_dp || isnan(dp)) {
            max_dp = isnan(dp) ? INFINITY : dp;
        }
        same_should += pg_ml_should_score(s->val, s->val_len) == s->should;
        scored += s->should;
        for (int t = 0; t < 2; t++) {
            same_dec[t] += (p >= thr[t]) == (s->p_py >= thr[t]);
        }
    }
    char msg[128];
    snprintf(msg, sizeof(msg), "should_score agreement %d/%d", same_should, n);
    check(same_should == n, msg);
    for (int t = 0; t < 2; t++) {
        snprintf(msg, sizeof(msg), "decision agreement @%.2f %d/%d", thr[t], same_dec[t], n);
        check(same_dec[t] == n, msg);
    }
    snprintf(msg, sizeof(msg), "max |p_C - p_Python| = %.3g (< 1e-9)", max_dp);
    check(max_dp < 1e-9, msg);
    sanity_checks();

    /* benchmark: every sample timed singly, BENCH_REPS passes */
    volatile double sink = 0.0;
    int m = 0;
    double t_batch0 = now_ns();
    for (int r = 0; r < BENCH_REPS; r++) {          /* untimed calls: mean */
        for (int i = 0; i < n; i++) {
            sample_t *s = &samples[i];
            sink += pg_ml_score(s->key_null ? NULL : s->key, s->key_len,
                                s->val, s->val_len);
        }
    }
    double batch_mean = (now_ns() - t_batch0) / (double)(BENCH_REPS * (n ? n : 1));
    for (int r = 0; r < BENCH_REPS; r++) {          /* single timed calls */
        for (int i = 0; i < n; i++) {
            sample_t *s = &samples[i];
            double t0 = now_ns();
            sink += pg_ml_score(s->key_null ? NULL : s->key, s->key_len,
                                s->val, s->val_len);
            times_ns[m++] = now_ns() - t0;
        }
    }
    double t_clk0 = now_ns();
    for (int i = 0; i < 1000; i++) {
        (void)now_ns();
    }
    double clock_ns = (now_ns() - t_clk0) / 1000.0;
    qsort(times_ns, (size_t)m, sizeof(double), cmp_double);
    (void)sink;

    printf("[ml-parity] SUMMARY model=\"%s\" samples=%d scored=%d "
           "agree@%.2f=%.2f%% agree@%.2f=%.2f%% max_dp=%.3g "
           "ns_per_call median=%.0f p99=%.0f mean=%.0f (timer %.0f ns, %d calls) %s\n",
           pg_ml_model_name(), n, scored, thr[0], 100.0 * same_dec[0] / (n ? n : 1),
           thr[1], 100.0 * same_dec[1] / (n ? n : 1), max_dp,
           times_ns[m / 2], times_ns[(size_t)(m * 0.99)], batch_mean, clock_ns, m,
           failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}

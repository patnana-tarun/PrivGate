/*
 * test_lat.c
 * ----------------------------------------------------------------------------
 * Unit test of common/pg_lat.c (FR-14): the fixed log-linear histogram must
 * give every percentile within its bucket error of the exact answer.
 *
 * For several sample distributions (constant, uniform, exponential-like,
 * bimodal with outliers, tiny values, huge values) the test fills a
 * histogram and a plain array, sorts the array, and checks for p in
 * {0, 1, 10, 50, 90, 99, 99.9, 100}:
 *     exact <= pg_lat_percentile() <= exact + exact/8 + 1
 * where exact = sorted[ceil(p/100 * n) - 1] (the p-th sample). Also checks
 * count / min / max / sum, the empty histogram, and pg_now_ns() monotony.
 * Exit 0 = all passed.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "../common/pg_lat.h"

#define SAMPLES 200000u

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static int failures;

/* xorshift64*: deterministic, good enough for test data. */
static uint64_t next_random(void)
{
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1Dull;
}

static double uniform01(void)
{
    return (double)(next_random() >> 11) / 9007199254740992.0;
}

static int compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static uint64_t sample(int kind)
{
    switch (kind) {
    case 0:  return 12345;                                         /* constant   */
    case 1:  return 1000 + next_random() % 99000;                  /* uniform    */
    case 2:  return (uint64_t)(-log(1.0 - uniform01()) * 20000.0); /* exp, 20 us */
    case 3:  return (next_random() % 100 == 0) ? 5000000 + next_random() % 5000000
                                               : 30000 + next_random() % 4000;
    case 4:  return next_random() % 16;                            /* tiny       */
    default: return (1ull << 40) + next_random() % (1ull << 38);   /* ~18 min    */
    }
}

static void check(int ok, const char *what, int kind, double p,
                  unsigned long long got, unsigned long long want)
{
    if (!ok) {
        printf("[test_lat] FAIL kind %d %s p=%.1f: got %llu exact %llu\n",
               kind, what, p, got, want);
        failures++;
    }
}

int main(void)
{
    static uint64_t values[SAMPLES];
    static pg_lat_hist_t hist;
    static const double percentiles[] = { 0.0, 1.0, 10.0, 50.0, 90.0, 99.0, 99.9, 100.0 };

    pg_lat_reset(&hist);
    if (pg_lat_percentile(&hist, 50.0) != 0) {
        printf("[test_lat] FAIL empty histogram is not 0\n");
        failures++;
    }

    for (int kind = 0; kind <= 5; kind++) {
        uint64_t sum = 0;
        pg_lat_reset(&hist);
        for (unsigned index = 0; index < SAMPLES; index++) {
            values[index] = sample(kind);
            sum += values[index];
            pg_lat_add(&hist, values[index]);
        }
        qsort(values, SAMPLES, sizeof(values[0]), compare_u64);
        check(hist.count == SAMPLES, "count", kind, 0, hist.count, SAMPLES);
        check(hist.min_ns == values[0], "min", kind, 0, hist.min_ns, values[0]);
        check(hist.max_ns == values[SAMPLES - 1], "max", kind, 100,
              hist.max_ns, values[SAMPLES - 1]);
        check(hist.sum_ns == sum, "sum", kind, 0, hist.sum_ns, sum);

        for (size_t index = 0; index < sizeof(percentiles) / sizeof(percentiles[0]); index++) {
            double p = percentiles[index];
            uint64_t rank = (uint64_t)ceil(p / 100.0 * SAMPLES);
            uint64_t exact = values[rank == 0 ? 0 : rank - 1];
            uint64_t got = pg_lat_percentile(&hist, p);
            check(got >= exact && got <= exact + exact / 8 + 1, "percentile",
                  kind, p, got, exact);
        }
        pg_lat_hist_t copy;
        pg_lat_copy(&hist, &copy);
        check(memcmp(&copy, &hist, sizeof(copy)) == 0, "copy", kind, 0, 0, 0);
        printf("[test_lat] kind %d: p50 %llu p99 %llu max %llu (exact p50 %llu p99 %llu)\n",
               kind, (unsigned long long)pg_lat_percentile(&hist, 50.0),
               (unsigned long long)pg_lat_percentile(&hist, 99.0),
               (unsigned long long)hist.max_ns,
               (unsigned long long)values[SAMPLES / 2 - 1],
               (unsigned long long)values[(uint64_t)ceil(0.99 * SAMPLES) - 1]);
    }

    uint64_t previous = pg_now_ns();
    for (int index = 0; index < 100000; index++) {
        uint64_t now = pg_now_ns();
        if (now < previous) {
            printf("[test_lat] FAIL pg_now_ns went backwards\n");
            failures++;
            break;
        }
        previous = now;
    }

    if (failures == 0) {
        printf("[test_lat] ALL CHECKS PASSED\n");
        return 0;
    }
    printf("[test_lat] %d CHECKS FAILED\n", failures);
    return 1;
}

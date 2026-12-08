/*
 * pg_lat.h
 * ----------------------------------------------------------------------------
 * Latency measurement for PrivGate (FR-14).
 *
 *   pg_now_ns()     monotonic nanoseconds. On QNX it is ClockCycles() scaled
 *                   by SYSPAGE cycles_per_sec; elsewhere clock_gettime().
 *   pg_lat_hist_t   fixed-size log-linear histogram (no allocation):
 *                   bucket = 8 sub-buckets per power of two, from 1 ns to
 *                   ~1100 s. Relative error of a percentile < 12.5 %.
 *
 * A histogram is written by ONE thread. Readers take a racy copy with
 * pg_lat_copy(); a torn read can only make one percentile slightly stale,
 * never crash. Exact samples for CSV dumps are kept by the caller.
 * ----------------------------------------------------------------------------
 */
#ifndef PG_LAT_H
#define PG_LAT_H

#include <stdint.h>

#define PG_LAT_SUB_BITS  3u
#define PG_LAT_BUCKETS   (64u << PG_LAT_SUB_BITS)    /* 512 buckets          */

typedef struct {
    uint64_t count;
    uint64_t sum_ns;
    uint64_t max_ns;
    uint64_t min_ns;
    uint32_t bucket[PG_LAT_BUCKETS];
} pg_lat_hist_t;

uint64_t pg_now_ns(void);

void     pg_lat_reset(pg_lat_hist_t *hist);
void     pg_lat_add(pg_lat_hist_t *hist, uint64_t ns);
void     pg_lat_copy(const volatile pg_lat_hist_t *src, pg_lat_hist_t *dst);
/* p in [0,100]. Returns the upper edge of the bucket holding the p-th
 * percentile (clamped to max_ns), 0 if empty. */
uint64_t pg_lat_percentile(const pg_lat_hist_t *hist, double p);

#endif /* PG_LAT_H */

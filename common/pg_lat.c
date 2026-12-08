/*
 * pg_lat.c
 * ----------------------------------------------------------------------------
 * Monotonic clock and fixed latency histogram. See pg_lat.h.
 * ----------------------------------------------------------------------------
 */
#include <string.h>
#include <time.h>
#include "pg_lat.h"

#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <inttypes.h>

uint64_t pg_now_ns(void)
{
    static uint64_t cycles_per_sec;
    if (cycles_per_sec == 0) {
        cycles_per_sec = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
        if (cycles_per_sec == 0) {
            cycles_per_sec = 1;
        }
    }
    uint64_t cycles = ClockCycles();
    /* split to avoid overflow of cycles * 1e9 */
    uint64_t sec  = cycles / cycles_per_sec;
    uint64_t rest = cycles % cycles_per_sec;
    return sec * 1000000000ull + (rest * 1000000000ull) / cycles_per_sec;
}
#else
uint64_t pg_now_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
}
#endif

static unsigned highest_bit(uint64_t value)
{
    unsigned bit = 0;
    while (value >>= 1) {
        bit++;
    }
    return bit;
}

/* Bucket index: top 3 bits after the leading one select the sub-bucket. */
static unsigned bucket_of(uint64_t ns)
{
    if (ns < (1u << PG_LAT_SUB_BITS)) {
        return (unsigned)ns;                       /* exact for tiny values */
    }
    unsigned top = highest_bit(ns);
    unsigned sub = (unsigned)((ns >> (top - PG_LAT_SUB_BITS)) & ((1u << PG_LAT_SUB_BITS) - 1u));
    unsigned index = ((top - PG_LAT_SUB_BITS + 1u) << PG_LAT_SUB_BITS) + sub;
    return index < PG_LAT_BUCKETS ? index : PG_LAT_BUCKETS - 1u;
}

/* Largest value that falls in bucket index. */
static uint64_t bucket_upper(unsigned index)
{
    if (index < (1u << PG_LAT_SUB_BITS)) {
        return index;
    }
    unsigned top = (index >> PG_LAT_SUB_BITS) + PG_LAT_SUB_BITS - 1u;
    unsigned sub = index & ((1u << PG_LAT_SUB_BITS) - 1u);
    uint64_t base = (1ull << top) | ((uint64_t)sub << (top - PG_LAT_SUB_BITS));
    return base + (1ull << (top - PG_LAT_SUB_BITS)) - 1u;
}

void pg_lat_reset(pg_lat_hist_t *hist)
{
    memset(hist, 0, sizeof(*hist));
}

void pg_lat_add(pg_lat_hist_t *hist, uint64_t ns)
{
    if (hist->count == 0 || ns < hist->min_ns) {
        hist->min_ns = ns;
    }
    hist->count++;
    hist->sum_ns += ns;
    if (ns > hist->max_ns) {
        hist->max_ns = ns;
    }
    hist->bucket[bucket_of(ns)]++;
}

void pg_lat_copy(const volatile pg_lat_hist_t *src, pg_lat_hist_t *dst)
{
    memcpy(dst, (const void *)src, sizeof(*dst));
}

uint64_t pg_lat_percentile(const pg_lat_hist_t *hist, double p)
{
    uint64_t total = 0;
    for (unsigned i = 0; i < PG_LAT_BUCKETS; i++) {
        total += hist->bucket[i];
    }
    if (total == 0) {
        return 0;
    }
    if (p <= 0.0) {
        return hist->min_ns;
    }
    if (p >= 100.0) {
        return hist->max_ns;
    }
    uint64_t rank = (uint64_t)((p / 100.0) * (double)total + 0.999999);
    if (rank == 0) {
        rank = 1;
    }
    uint64_t seen = 0;
    for (unsigned i = 0; i < PG_LAT_BUCKETS; i++) {
        seen += hist->bucket[i];
        if (seen >= rank) {
            uint64_t upper = bucket_upper(i);
            return upper < hist->max_ns ? upper : hist->max_ns;
        }
    }
    return hist->max_ns;
}

/*
 * pg_policy.h
 * ----------------------------------------------------------------------------
 * PrivGate privacy policies (lenient / standard / strict) and the mask-type
 * counters shared by the rules engine, the ML stage, the gateway, the
 * resource manager and the dashboard.
 *
 * Pure C99, no OS calls: builds and tests on Linux and QNX.
 * Implementation: common/pg_policy.c
 * ----------------------------------------------------------------------------
 */
#ifndef PG_POLICY_H
#define PG_POLICY_H

#include <stdint.h>

typedef enum {
    PG_POLICY_LENIENT  = 0,
    PG_POLICY_STANDARD = 1,
    PG_POLICY_STRICT   = 2,
    PG_POLICY_COUNT
} pg_policy_id_t;

#define PG_VIN_KEEP_WMI     0   /* keep 3-char maker code, mask the rest      */
#define PG_VIN_MASK_ALL     1

#define PG_GPS_MASK_ALL    (-1) /* gps_decimals value: mask the whole number  */

#define PG_ML_FLAG_ONLY     0   /* count + report, do not mask                */
#define PG_ML_MASK          1   /* mask when score >= ml_threshold            */

typedef struct {
    pg_policy_id_t id;
    int    vin_mode;        /* PG_VIN_KEEP_WMI / PG_VIN_MASK_ALL              */
    int    gps_decimals;    /* decimals kept (3 lenient, 2 standard) or -1    */
    int    ml_mode;         /* PG_ML_FLAG_ONLY / PG_ML_MASK                   */
    double ml_threshold;    /* standard 0.50, strict 0.30, lenient 0.50 (flag) */
    int    tls_drop;        /* 1 = wipe payload of TLS records (strict)       */
    int    can_unknown_wipe;/* 1 = wipe data of CAN ids no rule knows (strict) */
} pg_policy_t;

/* Fill *out with the built-in settings for a policy id. */
void        pg_policy_get(pg_policy_id_t id, pg_policy_t *out);
/* "lenient" / "standard" / "strict" (case-insensitive, trailing whitespace
 * and newline ignored). Returns 0 and sets *id, or -1 if unknown. */
int         pg_policy_parse(const char *name, pg_policy_id_t *id);
const char *pg_policy_name(pg_policy_id_t id);

/* ------------------------------------------------------------ mask types -- */
/* Every masked field is counted under exactly one type. The JSON names
 * (pg_mask_name) are part of the /dev/privgw/stats contract. */
typedef enum {
    PG_MASK_PASSWORD = 0,  /* password=, pwd=, "password":, MQTT password     */
    PG_MASK_TOKEN,         /* tokens, api keys, Authorization, Cookie, secrets */
    PG_MASK_EMAIL,         /* e-mail local part                               */
    PG_MASK_PHONE,         /* phone numbers                                   */
    PG_MASK_CARD,          /* Luhn-valid card numbers, cvv/cvc                */
    PG_MASK_VIN,           /* vehicle identification numbers                  */
    PG_MASK_GPS,           /* latitude / longitude precision                  */
    PG_MASK_ID,            /* user names, MQTT client id/username, driver ids */
    PG_MASK_AI,            /* masked because of the ML detector               */
    PG_MASK_COUNT
} pg_mask_type_t;

const char *pg_mask_name(pg_mask_type_t type);   /* "password", "token", ... */

typedef struct {
    uint64_t masked[PG_MASK_COUNT];  /* fields masked, by type                */
    uint64_t ai_flagged;             /* ML score >= threshold but flag-only   */
    uint64_t ml_scored;              /* values given to the ML detector       */
    uint64_t decode_errors;          /* payloads wiped: could not be decoded  */
    uint64_t tls_dropped;            /* TLS payloads wiped by policy          */
} pg_counts_t;

#endif /* PG_POLICY_H */

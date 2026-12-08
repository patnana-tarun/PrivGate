/*
 * pg_rules.h
 * ----------------------------------------------------------------------------
 * PrivGate rules engine: masks personal data and secrets inside one
 * application payload, IN PLACE and with the SAME LENGTH (so TCP, MQTT and
 * JSON framing stay valid and Wireshark still decodes the result).
 *
 *   HTTP / form / query : password, passwd, pwd, pass, token, api_key,
 *                         secret, session, Authorization, Cookie, e-mails,
 *                         phone numbers, Luhn-checked card numbers, cvv/cvc.
 *                         Keys only match at word boundaries
 *                         ("compass=north" is NOT a password).
 *   JSON                : configurable sensitive keys, string AND number
 *                         values ("password":"x", "lat":48.13512).
 *   MQTT 3.1.1          : CONNECT client id / username / password; PUBLISH
 *                         topic (VIN segments) and JSON payload; several MQTT
 *                         packets per TCP segment.
 *   VIN                 : keep the 3-character maker code (policy), mask
 *                         the other 14 characters.
 *   GPS                 : keep N decimals (policy), mask the rest digits.
 *   ML                  : every value not masked by a rule is scored by
 *                         pg_ml_score(); policy decides mask / flag.
 *   Continuation        : a value cut at the end of a TCP segment keeps
 *                         being masked at the start of the next in-order
 *                         segment of the same flow (FR-10).
 *
 * Pure C99, no allocation after pg_flow_table_create(), no OS calls.
 * Implementation: common/pg_rules.c (+ helpers it may add in common/).
 * ----------------------------------------------------------------------------
 */
#ifndef PG_RULES_H
#define PG_RULES_H

#include <stdint.h>
#include "pg_policy.h"
#include "pg_lat.h"

/* Application protocol detected for a payload. */
typedef enum {
    PG_PROTO_OTHER = 0,   /* text scanned with generic rules               */
    PG_PROTO_HTTP,
    PG_PROTO_JSON,        /* bare JSON (e.g. over UDP)                      */
    PG_PROTO_MQTT,
    PG_PROTO_TLS,
    PG_PROTO_BINARY,      /* non-text, nothing to scan (left as is)         */
    PG_PROTO_COUNT
} pg_app_proto_t;

const char *pg_app_proto_name(pg_app_proto_t proto);   /* "HTTP", "MQTT"... */

/* Per-packet metadata the gateway extracts from L3/L4 headers. */
typedef struct {
    uint8_t  l4_proto;          /* 6 = TCP, 17 = UDP                         */
    uint8_t  tcp_flags;         /* low 8 flag bits (FIN=0x01 SYN=0x02 RST=0x04) */
    uint8_t  src_ip[4];
    uint8_t  dst_ip[4];
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t tcp_seq;           /* TCP only                                   */
} pg_pkt_meta_t;

/* Fixed-size flow table for value continuation (FR-10) and MQTT packets
 * split across segments. Allocated once at start-up. */
typedef struct pg_flow_table pg_flow_table_t;
pg_flow_table_t *pg_flow_table_create(void);
void             pg_flow_table_destroy(pg_flow_table_t *table);
void             pg_flow_table_reset(pg_flow_table_t *table);

/* Called once per AI decision (score >= threshold). NEVER receives the
 * value itself: only the key name (may be empty), value length and score. */
typedef void (*pg_ai_catch_fn)(void *user, const uint8_t *key, uint32_t key_len,
                               uint32_t value_len, double score, int masked);

typedef struct {
    const pg_policy_t *policy;     /* required                                */
    pg_counts_t       *counts;     /* required; counters are ADDED to         */
    pg_flow_table_t   *flows;      /* NULL = no continuation across segments  */
    pg_lat_hist_t     *ml_hist;    /* NULL = do not time ML calls (per token) */
    pg_ai_catch_fn     on_ai;      /* NULL = no callback                      */
    void              *on_ai_user;
} pg_rules_ctx_t;

typedef struct {
    uint32_t       masked_fields;  /* fields masked in this payload           */
    uint32_t       ai_catches;     /* of which by the ML detector             */
    uint8_t        wipe;           /* 1 = caller must zero the whole payload
                                      (cannot be decoded safely, or TLS under
                                      a tls_drop policy); counters updated    */
    pg_app_proto_t proto;
} pg_result_t;

/* Sanitize one payload in place. meta may be NULL (no ports, no flow).
 * Never reads or writes outside payload[0, len). */
pg_result_t pg_sanitize(pg_rules_ctx_t *ctx, const pg_pkt_meta_t *meta,
                        uint8_t *payload, uint32_t len);

/* Luhn check over the digits of text (separators ' ', '-' ignored).
 * Exposed for tests. */
int pg_luhn_ok(const uint8_t *text, uint32_t len);

#endif /* PG_RULES_H */

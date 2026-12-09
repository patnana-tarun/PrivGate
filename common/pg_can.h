/*
 * pg_can.h
 * ----------------------------------------------------------------------------
 * PrivGate CAN sanitizer: masks personal data inside CAN / CAN FD frames
 * stored as LINKTYPE_CAN_SOCKETCAN (227) records, IN PLACE and with the SAME
 * LENGTH, so the clean pcap still opens in Wireshark (CAN, ISO-TP, UDS,
 * OBD-II and J1939 dissectors keep working).
 *
 * Record layout (tcpdump.org LINKTYPE_CAN_SOCKETCAN), 8-byte header + data:
 *   0..3  CAN ID + flags, BIG-endian: bit 31 EFF (29-bit id), bit 30 RTR,
 *         bit 29 ERR (error frame), bits 0..28 the id
 *   4     payload length (0..8 classic, 0..64 CAN FD)
 *   5     FD flags: 0x01 BRS, 0x02 ESI, 0x04 FDF (frame is CAN FD)
 *   6     reserved (0)
 *   7     reserved / len8_dlc
 *   8..   data
 *
 * What is masked (every rule keeps the frame header and length):
 *   ISO-TP diagnostics   11-bit ids 0x700..0x7FF and 29-bit 0x18DA/0x18DB..
 *     OBD-II 09 02  VIN  (49 02 01 + 17 chars)          -> vin policy
 *     UDS 62 F1 90  VIN  (ReadDataByIdentifier reply)    -> vin policy
 *     UDS 2E F1 90  VIN  (WriteDataByIdentifier request) -> vin policy
 *     UDS 67 odd    SecurityAccess seed, 27 even = key   -> token (always)
 *     The service header is in the Single / First Frame; the VIN tail
 *     arrives in Consecutive Frames that are masked as they pass, so the
 *     in-order pipeline never has to reach back. A Consecutive Frame that
 *     does not continue a known message (lost First Frame, wrong sequence
 *     number, > 1 s gap) has its data wiped: fail closed.
 *   J1939 (29-bit)
 *     PGN 65267 Vehicle Position (lat/lon, 1e-7 deg, -210 offset) -> gps
 *     TP.CM / TP.DT (BAM and RTS/CTS) carrying PGN 65260 VIN       -> vin
 *     TP carrying PGN 65131 Driver's identification                -> id
 *   Per-id rules (built-in bench ids, or a rules text, see pg_can_rules_parse)
 *     gps_e7  two signed 32-bit little-endian 1e-7 degree values
 *     id      ASCII identifier, every byte -> '*'
 *     token   binary secret, every byte -> 0
 *     wipe    data -> 0
 *     safe    known harmless signal (allow-list for strict)
 *   strict policy: any other id (not diagnostic, not a known J1939 PGN, no
 *     rule) has its data wiped (can_unknown_wipe); lenient / standard keep it.
 *   Malformed records (shorter than the header, length > 8 without FDF,
 *     invalid FD length, CAN XL, record shorter than its length) keep the
 *     8-byte header and lose the data. Bytes after `len` are zeroed.
 *
 * Pure C99, no allocation after pg_can_state_create(), no OS calls.
 * ----------------------------------------------------------------------------
 */
#ifndef PG_CAN_H
#define PG_CAN_H

#include <stdint.h>
#include "pg_policy.h"

#define PG_LINKTYPE_ETHERNET    1u
#define PG_LINKTYPE_CAN         227u    /* LINKTYPE_CAN_SOCKETCAN             */

#define PG_CAN_HDR_LEN          8u
#define PG_CAN_MAX_DATA         64u
#define PG_CAN_MTU              16u     /* classic record: 8 + 8              */
#define PG_CAN_FD_MTU           72u     /* CAN FD record: 8 + 64              */

#define PG_CAN_EFF_FLAG         0x80000000u
#define PG_CAN_RTR_FLAG         0x40000000u
#define PG_CAN_ERR_FLAG         0x20000000u
#define PG_CAN_EFF_MASK         0x1FFFFFFFu
#define PG_CAN_SFF_MASK         0x000007FFu
#define PG_CANFD_BRS            0x01u
#define PG_CANFD_ESI            0x02u
#define PG_CANFD_FDF            0x04u

#define PG_CAN_MAX_RULES        64
#define PG_CAN_ISOTP_FLOWS      64      /* ISO-TP messages in progress        */
#define PG_CAN_J1939_SESSIONS   32      /* J1939 TP sessions in progress      */
#define PG_CAN_ISOTP_TIMEOUT_NS 1000000000ull  /* N_Cr: 1 s between frames   */

/* Kind of a frame, for counters and the dashboard. */
typedef enum {
    PG_CAN_KIND_RAW = 0,     /* plain signal frame                           */
    PG_CAN_KIND_ISOTP,       /* diagnostics (ISO-TP: OBD-II / UDS)            */
    PG_CAN_KIND_J1939,       /* 29-bit J1939                                  */
    PG_CAN_KIND_ERROR,       /* error frame                                   */
    PG_CAN_KIND_BAD,         /* malformed record                              */
    PG_CAN_KIND_COUNT
} pg_can_kind_t;

const char *pg_can_kind_name(pg_can_kind_t kind);   /* "CAN", "ISO-TP", ... */

/* Rule actions for one CAN id. */
typedef enum {
    PG_CAN_ACT_SAFE = 0,     /* known harmless, kept by every policy          */
    PG_CAN_ACT_GPS_E7,       /* int32 LE lat @0, lon @4, 1e-7 degrees         */
    PG_CAN_ACT_ID,           /* bytes [start, start+len) -> '*'               */
    PG_CAN_ACT_TOKEN,        /* bytes [start, start+len) -> 0                 */
    PG_CAN_ACT_WIPE,         /* whole data -> 0                               */
    PG_CAN_ACT_COUNT
} pg_can_action_t;

typedef struct {
    uint32_t        id;      /* 11- or 29-bit id                              */
    uint8_t         ext;     /* 1 = 29-bit id                                 */
    uint8_t         action;  /* pg_can_action_t                               */
    uint8_t         start;   /* first data byte (ID / TOKEN)                  */
    uint8_t         len;     /* bytes (ID / TOKEN), 0 = to the end            */
} pg_can_rule_t;

/* CAN counters (added to; owned by the caller, published like pg_counts_t). */
typedef struct {
    uint64_t frames;                 /* records seen                           */
    uint64_t by_kind[PG_CAN_KIND_COUNT];
    uint64_t ext_ids;                /* 29-bit frames                          */
    uint64_t fd_frames;              /* CAN FD frames                          */
    uint64_t rtr_frames;
    uint64_t isotp_msgs;             /* ISO-TP messages started (SF + FF)      */
    uint64_t isotp_errors;           /* orphan / out-of-sequence CFs wiped     */
    uint64_t j1939_tp_msgs;          /* J1939 TP sessions started              */
    uint64_t masked_bytes;           /* data bytes changed by masking          */
    uint64_t unknown_wiped;          /* strict: unknown ids wiped              */
    uint64_t malformed;              /* bad records (data wiped)               */
    uint64_t ids_seen;               /* distinct ids (approximate, 1024 bins)  */
} pg_can_counts_t;

/* Decoded header of one record. */
typedef struct {
    uint32_t id;             /* without flags                                 */
    uint8_t  ext, rtr, err, fd;
    uint8_t  len;            /* data bytes                                    */
    uint8_t  fd_flags;
} pg_can_hdr_t;

/* Validate and decode a record header. Returns 0, or -1 if malformed
 * (the caller keeps the 8-byte header and wipes the rest). */
int pg_can_parse(const uint8_t *rec, uint32_t caplen, pg_can_hdr_t *out);

/* Write an 8-byte record header (used by capture backends and tests). */
void pg_can_put_header(uint8_t hdr[8], uint32_t id, int ext, int rtr, int err,
                       uint8_t len, uint8_t fd_flags);

/* State: ISO-TP flows, J1939 TP sessions, rule table, id bitmap. */
typedef struct pg_can_state pg_can_state_t;
pg_can_state_t *pg_can_state_create(void);   /* with the built-in bench rules */
void            pg_can_state_destroy(pg_can_state_t *state);
void            pg_can_state_reset(pg_can_state_t *state);   /* flows only */

/* Rules. pg_can_rules_clear removes every rule (built-in ones too). */
void pg_can_rules_clear(pg_can_state_t *state);
int  pg_can_rule_add(pg_can_state_t *state, const pg_can_rule_t *rule);
int  pg_can_rule_count(const pg_can_state_t *state);
/* Parse a rules text (one rule per line, '#' comments):
 *     <id> [ext] safe|gps_e7|wipe
 *     <id> [ext] id|token [start [len]]
 * e.g. "0x5A0 id 0 8", "0x18FEF100 ext safe". Ids are hex (0x..) or decimal.
 * Returns the number of rules added, or -(line number) of the first bad
 * line (nothing after it is added). */
int  pg_can_rules_parse(pg_can_state_t *state, const char *text);
const char *pg_can_action_name(pg_can_action_t action);

typedef struct {
    uint32_t      masked_fields;   /* fields masked (also in counts->masked)   */
    uint32_t      masked_bytes;    /* data bytes changed                       */
    uint8_t       wiped;           /* data wiped (fail closed / strict)        */
    uint8_t       kind;            /* pg_can_kind_t                            */
} pg_can_result_t;

/* Sanitize one record in place (header kept). ts_ns orders ISO-TP timeouts
 * (capture time). counts gets masked[PG_MASK_VIN/GPS/ID/TOKEN] added;
 * can gets the CAN counters. Never touches rec beyond caplen. */
pg_can_result_t pg_can_sanitize(pg_can_state_t *state, const pg_policy_t *policy,
                                pg_counts_t *counts, pg_can_counts_t *can,
                                uint8_t *rec, uint32_t caplen, uint64_t ts_ns);

/* Helpers exposed for tests and tools. */
int32_t  pg_can_quantize_e7(int32_t value, int decimals);   /* -1: -> 0       */
uint32_t pg_can_j1939_pgn(uint32_t id29);

#endif /* PG_CAN_H */

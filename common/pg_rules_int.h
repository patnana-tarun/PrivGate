/*
 * pg_rules_int.h
 * ----------------------------------------------------------------------------
 * INTERNAL header of the rules engine, shared by pg_rules.c (protocol
 * detection, flow table, MQTT, TLS) and pg_rules_text.c (text scanner:
 * key rules, free-text detectors, ML stage). Not part of the public API.
 *
 * Scan model: a scan works on a buffer b[0, n). Bytes before `base` are the
 * tail of the PREVIOUS segment of the same TCP flow (already masked and
 * already sent); they are only there so that a key, separator or value cut
 * by the segment boundary is still recognised. A field is counted only if
 * this scan changed a byte at or after `base` and it was not already masked
 * in the tail (so a field split over two segments is counted once).
 * ----------------------------------------------------------------------------
 */
#ifndef PG_RULES_INT_H
#define PG_RULES_INT_H

#include <stdint.h>
#include "pg_rules.h"

#define PG_TAIL_CAP     256u     /* bytes of the previous segment kept per flow */
#define PG_MAX_CAND      96u     /* ML candidates remembered per scan          */
#define PG_KEY_MAX       64u     /* longest key name considered                */

/* How a value that runs past the segment end is terminated. */
enum {
    PG_TERM_NONE = 0,
    PG_TERM_FORM,        /* & ; " whitespace                                  */
    PG_TERM_QUOTE,       /* "                                                 */
    PG_TERM_HEADER,      /* CR or LF                                          */
    PG_TERM_JSTR,        /* unescaped "                                       */
    PG_TERM_JSTR_ESC,    /* \" (JSON inside a JSON string)                     */
    PG_TERM_JNUM,        /* first byte that is not part of a number            */
    PG_TERM_PHONE,       /* first byte that is no digit / separator; masks
                            digits only, 'esc' counts the digits so far (<=15) */
    PG_TERM_SQUOTE,      /* unescaped ' (single-quoted JSON-like string)       */
    PG_TERM_IBAN,        /* first byte that is no A-Z / digit / space; masks
                            A-Z and digits only                                */
    PG_TERM_PEM          /* '-' (of "-----END"); keeps CR / LF                 */
};

/* "We are inside a masked value" state carried to the next segment. */
typedef struct {
    uint8_t active;
    uint8_t term;        /* PG_TERM_*                                          */
    uint8_t esc;         /* the previous segment ended on a backslash          */
    uint8_t ch;          /* mask byte: '*' or '0'                              */
    uint8_t type;        /* pg_mask_type_t of the field                        */
    uint8_t counted;     /* the field was already counted                      */
} pg_open_t;

/* ML candidate: a key/value the rules saw but did not mask. */
enum { PG_CAND_VALUE = 0, PG_CAND_TEXT, PG_CAND_SKIP };
typedef struct {
    uint32_t ks, kl;     /* key offset / length (kl may be 0)                 */
    uint32_t vs, ve;     /* value [vs, ve)                                     */
    uint8_t  kind;       /* VALUE: score whole value; TEXT: score its tokens;
                            SKIP: never score (benign header)                 */
    uint8_t  unterm;     /* the value runs into b[n] (no terminator seen)      */
    uint8_t  term;       /* PG_TERM_* that would end it                        */
    uint8_t  esc;        /* it ends on a pending backslash                     */
} pg_cand_t;

typedef struct {
    pg_rules_ctx_t *ctx;
    pg_result_t    *res;
    uint8_t        *b;
    uint32_t        n;
    uint32_t        base;      /* first byte of the current segment            */
    uint8_t         bol0;      /* b[0] is at the beginning of a line           */
    uint8_t         open_end;  /* b[n] is a TCP segment end: more may follow  */
    uint8_t         topic;     /* scanning an MQTT topic: relaxed VIN rule    */
    pg_open_t       open;      /* OUT: value still open at b[n]                */
    uint32_t        ncand;
    pg_cand_t       cand[PG_MAX_CAND];
} pg_scan_t;

void pg_scan_init(pg_scan_t *sc, pg_rules_ctx_t *ctx, pg_result_t *res,
                  uint8_t *b, uint32_t n, uint32_t base, int bol0, int open_end);

/* Full text rules: HTTP headers, form/query, JSON members, free-text
 * detectors (e-mail, phone, card, VIN, GPS pairs) and the ML stage. */
void pg_scan_text(pg_scan_t *sc);

/* Free-text detectors only (MQTT topics). */
void pg_scan_freetext(pg_scan_t *sc);

/* Binary name fields (DNS labels): VIN detector only; set sc->topic = 1 for
 * case-insensitive VINs. */
void pg_scan_names(pg_scan_t *sc);

/* Continue a value left open by the previous segment: masks b from 0 up to
 * the terminator (and counts the field if that was not done yet). Returns
 * the number of bytes masked; *still is set to the open state if the value
 * is still not terminated at b[n]. */
uint32_t pg_open_apply(const pg_open_t *open, uint8_t *b, uint32_t n, pg_open_t *still,
                       pg_rules_ctx_t *ctx, pg_result_t *res);

/* Byte masking with change tracking: returns 1 if a byte in the current
 * segment changed, 2 if a tail byte changed, 0 if nothing changed. */
unsigned pg_scan_mask_byte(pg_scan_t *sc, uint32_t index, uint8_t ch);

/* Count one field of the given type if this segment changed a byte of it
 * and its part inside the tail (if any) holds no mask byte yet. */
void pg_scan_field_done(pg_scan_t *sc, pg_mask_type_t type, uint32_t start, unsigned flags);

/* Character helpers shared by both files. */
static inline int pg_is_digit(uint8_t c) { return c >= '0' && c <= '9'; }
static inline int pg_is_alpha(uint8_t c) { c |= 0x20; return c >= 'a' && c <= 'z'; }
static inline int pg_is_alnum(uint8_t c) { return pg_is_digit(c) || pg_is_alpha(c); }
static inline int pg_is_ws(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

#endif /* PG_RULES_INT_H */

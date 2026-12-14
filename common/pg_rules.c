/*
 * pg_rules.c
 * ----------------------------------------------------------------------------
 * PrivGate rules engine: protocol detection, TCP flow table, MQTT 3.1.1,
 * TLS and the pg_sanitize() entry point (see pg_rules.h). The text rules
 * (HTTP headers, form, JSON, free text, ML stage) live in pg_rules_text.c.
 *
 * Dispatch per payload:
 *   TLS record header (0x14-0x17 0x03 0x00-0x04), port 443/8883, or a flow
 *   already seen as TLS -> PG_PROTO_TLS: kept, or wiped under tls_drop.
 *   TCP port 1883 (either side) -> MQTT framing. Anything that cannot be
 *   decoded there (and is not explained by flow state) -> wipe (fail closed).
 *   UDP port 53 / 5353 / 5355 -> DNS names: VIN labels masked.
 *   Otherwise HTTP / JSON / other text -> text rules; mostly non-text bytes
 *   -> PG_PROTO_BINARY, left as is, except bytes the rules cannot read but
 *   that may hold text: an HTTP body with a Content-Encoding (gzip, br, ...)
 *   or in UTF-16 / UTF-32, binary inside an HTTP flow, and UTF-16 / UTF-32
 *   payloads -> wiped (decode_errors), also in later segments of the body.
 *
 * Continuation (FR-10). The flow table (fixed array, hashed directional
 * 5-tuple, 8-slot probe, the oldest entry of the probe window is evicted)
 * keeps per flow:
 *   - next expected sequence number;
 *   - the last <= 256 bytes of the previous segment AFTER masking ("tail");
 *   - an "open value" state (we are inside a masked value, terminator set);
 *   - MQTT state: REPARSE (the previous segment ended inside a packet's
 *     header: the tail holds the packet start), BODY_TEXT (inside a PUBLISH
 *     payload: N bytes left, tail = end of the payload text), BODY_MASK /
 *     BODY_SKIP (N bytes of a packet too large to re-parse left).
 * On the next in-order segment (seq == expected) the open value is masked
 * first, then the rules run over scratch = tail || payload and only the
 * payload part is copied back, so a key, a separator or a value cut by the
 * boundary is still found. Gap -> state dropped; retransmission of an older
 * segment -> processed on its own, state untouched; FIN/RST -> entry freed.
 * The scratch buffer lives in the flow table (one thread per ctx), so
 * pg_sanitize uses no static mutable data and ~5 KB of stack.
 * ----------------------------------------------------------------------------
 */
#include <stdlib.h>
#include <string.h>
#include "pg_rules_int.h"

#define PG_FLOW_SLOTS   1024u
#define PG_FLOW_PROBE      8u
#define PG_SCRATCH_CAP  (65535u + PG_TAIL_CAP)

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u

enum { MQ_NONE = 0, MQ_REPARSE, MQ_BODY_TEXT, MQ_BODY_MASK, MQ_BODY_SKIP };

#define PG_WIPE_TO_HTTP 0xFFFFFFFFu

typedef struct {
    uint8_t   in_use;
    uint8_t   has_seq;
    uint8_t   tls;          /* sticky: flow carries TLS records              */
    uint8_t   proto;        /* last pg_app_proto_t                           */
    uint8_t   key[12];      /* src ip, dst ip, src port, dst port            */
    uint32_t  next_seq;
    uint64_t  stamp;        /* LRU clock                                     */
    uint8_t   mode;         /* MQ_*                                          */
    uint8_t   bol0;         /* tail[0] is at the beginning of a line         */
    uint16_t  tail_len;
    uint32_t  mqtt_rem;     /* bytes of the current MQTT packet still to come */
    uint32_t  body_wipe;    /* bytes of an unreadable HTTP body still to wipe;
                               PG_WIPE_TO_HTTP: until the next HTTP message  */
    uint8_t   hdr_open;     /* an HTTP header block continues in the next
                               segment (no "\r\n\r\n" seen yet)            */
    uint8_t   hdr_unread;   /* ... and its headers so far make the body
                               unreadable                                    */
    int64_t   hdr_clen;     /* ... Content-Length seen so far, or -1         */
    pg_open_t open;
    uint8_t   tail[PG_TAIL_CAP];
} pg_flow_t;

struct pg_flow_table {
    uint64_t  clock;
    pg_flow_t flows[PG_FLOW_SLOTS];
    uint8_t   scratch[PG_SCRATCH_CAP];
};

/* ----------------------------------------------------------- names -- */
const char *pg_app_proto_name(pg_app_proto_t proto)
{
    static const char *const names[PG_PROTO_COUNT] = {
        "OTHER", "HTTP", "JSON", "MQTT", "TLS", "BINARY"
    };
    if ((int)proto < 0 || proto >= PG_PROTO_COUNT) {
        return "?";
    }
    return names[proto];
}

/* ------------------------------------------------------- flow table -- */
pg_flow_table_t *pg_flow_table_create(void)
{
    return calloc(1, sizeof(pg_flow_table_t));
}

void pg_flow_table_destroy(pg_flow_table_t *table)
{
    free(table);
}

void pg_flow_table_reset(pg_flow_table_t *table)
{
    if (table != NULL) {
        memset(table->flows, 0, sizeof(table->flows));
        table->clock = 0;
    }
}

static void flow_clear_state(pg_flow_t *flow)
{
    flow->mode = MQ_NONE;
    flow->mqtt_rem = 0;
    flow->tail_len = 0;
    flow->bol0 = 1;
    memset(&flow->open, 0, sizeof(flow->open));
}

/* Find or create the entry of the flow (directional 5-tuple). */
static pg_flow_t *flow_get(pg_flow_table_t *table, const pg_pkt_meta_t *meta)
{
    uint8_t key[12];
    memcpy(key, meta->src_ip, 4);
    memcpy(key + 4, meta->dst_ip, 4);
    key[8] = (uint8_t)(meta->src_port >> 8);
    key[9] = (uint8_t)meta->src_port;
    key[10] = (uint8_t)(meta->dst_port >> 8);
    key[11] = (uint8_t)meta->dst_port;
    uint32_t hash = 2166136261u;                         /* FNV-1a            */
    for (int i = 0; i < 12; i++) {
        hash = (hash ^ key[i]) * 16777619u;
    }
    table->clock++;
    pg_flow_t *free_slot = NULL, *oldest = NULL;
    for (uint32_t probe = 0; probe < PG_FLOW_PROBE; probe++) {
        pg_flow_t *flow = &table->flows[(hash + probe) & (PG_FLOW_SLOTS - 1u)];
        if (flow->in_use && memcmp(flow->key, key, sizeof(key)) == 0) {
            flow->stamp = table->clock;
            return flow;
        }
        if (!flow->in_use) {
            if (free_slot == NULL) {
                free_slot = flow;
            }
        } else if (oldest == NULL || flow->stamp < oldest->stamp) {
            oldest = flow;
        }
    }
    pg_flow_t *flow = free_slot != NULL ? free_slot : oldest;
    memset(flow, 0, sizeof(*flow));
    flow->in_use = 1;
    flow->bol0 = 1;
    memcpy(flow->key, key, sizeof(key));
    flow->stamp = table->clock;
    return flow;
}

static int is_word(uint8_t c)
{
    return pg_is_alnum(c) || c == '_' || c == '-';
}

/* Keep the last <= PG_TAIL_CAP bytes of buf[from, to) as the flow tail,
 * starting after a word boundary when possible. */
static void save_tail(pg_flow_t *flow, const uint8_t *buf, uint32_t from, uint32_t to,
                      const pg_open_t *open, int bol_at_from)
{
    uint32_t avail = to - from;
    uint32_t ts = to - (avail < PG_TAIL_CAP ? avail : PG_TAIL_CAP);
    if (ts > from) {
        uint32_t limit = ts + 64;
        while (ts < to && ts < limit && is_word(buf[ts]) && is_word(buf[ts - 1])) {
            ts++;
        }
    }
    flow->bol0 = (uint8_t)(ts > from ? buf[ts - 1] == '\n' : bol_at_from != 0);
    flow->tail_len = (uint16_t)(to - ts);
    memcpy(flow->tail, buf + ts, to - ts);
    if (open != NULL) {
        flow->open = *open;
    } else {
        memset(&flow->open, 0, sizeof(flow->open));
    }
}

/* ------------------------------------------------- classification -- */
static int is_tls_record(const uint8_t *b, uint32_t len)
{
    return len >= 3 && b[0] >= 0x14 && b[0] <= 0x17 && b[1] == 0x03 && b[2] <= 0x04;
}

static int starts_http(const uint8_t *b, uint32_t len)
{
    static const char *const starts[] = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ",
        "CONNECT ", "TRACE ", "HTTP/1."
    };
    for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
        size_t sl = strlen(starts[i]);
        if (len >= sl && memcmp(b, starts[i], sl) == 0) {
            return 1;
        }
    }
    return 0;
}

static pg_app_proto_t classify_text(const uint8_t *b, uint32_t len)
{
    if (starts_http(b, len)) {
        return PG_PROTO_HTTP;
    }
    uint32_t ctrl = 0, high = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = b[i];
        if ((c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7F) {
            ctrl++;
        } else if (c >= 0x80) {
            high++;
        }
    }
    if ((uint64_t)ctrl * 16 > len || (uint64_t)high * 4 > len) {
        return PG_PROTO_BINARY;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (!pg_is_ws(b[i])) {
            return (b[i] == '{' || b[i] == '[') ? PG_PROTO_JSON : PG_PROTO_OTHER;
        }
    }
    return PG_PROTO_OTHER;
}

/* ------------------------------------------- bodies the rules cannot read --
 * The text rules read ASCII / UTF-8. An HTTP body that is compressed
 * (Content-Encoding other than identity) or wide text (UTF-16 / UTF-32:
 * charset, BOM or the NUL pattern) would pass them unread, so it is wiped
 * (fail closed), in this segment and in the following ones of the same flow
 * (Content-Length bytes, or until the next HTTP message). Found on the Pi:
 * a gzip body and a UTF-16LE body kept their "password" under strict. */
static int ci_starts(const uint8_t *b, uint32_t n, const char *s)
{
    uint32_t sl = (uint32_t)strlen(s);
    if (n < sl) {
        return 0;
    }
    for (uint32_t i = 0; i < sl; i++) {
        uint8_t c = b[i];
        if (c >= 'A' && c <= 'Z') {
            c = (uint8_t)(c + 32);
        }
        if (c != (uint8_t)s[i]) {
            return 0;
        }
    }
    return 1;
}

static int ci_contains(const uint8_t *b, uint32_t n, const char *s)
{
    uint32_t sl = (uint32_t)strlen(s);
    for (uint32_t i = 0; i + sl <= n; i++) {
        if (ci_starts(b + i, n - i, s)) {
            return 1;
        }
    }
    return 0;
}

/* Wide text: a UTF-16 / UTF-32 BOM, or the first <= 64 bytes are only NUL and
 * printable ASCII with >= 40 % NUL (ASCII text in UTF-16 / UTF-32). */
static int looks_wide_text(const uint8_t *b, uint32_t n)
{
    if (n >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))) {
        return 1;
    }
    uint32_t m = n < 64u ? n : 64u, zeros = 0;
    if (m < 16) {
        /* short: only the strict UTF-16 pattern of ASCII text (every other
         * byte NUL, the rest printable), at least 3 characters */
        if (m < 6) {
            return 0;
        }
        for (uint32_t odd = 0; odd < 2; odd++) {
            uint32_t i = 0;
            while (i < m) {
                uint8_t c = b[i];
                int want_zero = (i & 1u) == odd;
                if (want_zero ? c != 0
                              : !((c >= 0x20 && c < 0x7F) || c == '\t' || c == '\r' || c == '\n')) {
                    break;
                }
                i++;
            }
            if (i == m) {
                return 1;
            }
        }
        return 0;
    }
    for (uint32_t i = 0; i < m; i++) {
        uint8_t c = b[i];
        if (c == 0) {
            zeros++;
        } else if (!((c >= 0x20 && c < 0x7F) || c == '\t' || c == '\r' || c == '\n')) {
            return 0;
        }
    }
    return zeros * 10u >= m * 4u;
}

/* End of the HTTP header block ("\r\n\r\n"), or 0 if not in [0, n). */
static uint32_t http_header_end(const uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i + 3 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
            return i + 4;
        }
    }
    return 0;
}

/* Headers [0, he): 1 if the body cannot be read as text. *clen = Content-Length
 * or -1. */
static int http_body_unreadable(const uint8_t *b, uint32_t he, int64_t *clen)
{
    int unreadable = 0;
    *clen = -1;
    uint32_t i = 0;
    while (i < he) {
        uint32_t e = i;
        while (e < he && b[e] != '\n') {
            e++;
        }
        const uint8_t *line = b + i;
        uint32_t ll = e - i;
        if (ci_starts(line, ll, "content-encoding:")) {
            uint32_t v = 17;
            while (v < ll && (line[v] == ' ' || line[v] == '\t')) {
                v++;
            }
            if (v < ll && line[v] != '\r' && !ci_starts(line + v, ll - v, "identity")) {
                unreadable = 1;
            }
        } else if (ci_starts(line, ll, "content-type:")) {
            if (ci_contains(line, ll, "utf-16") || ci_contains(line, ll, "utf-32") ||
                ci_contains(line, ll, "ucs-2") || ci_contains(line, ll, "utf16") ||
                ci_contains(line, ll, "utf32")) {
                unreadable = 1;
            }
        } else if (ci_starts(line, ll, "transfer-encoding:")) {
            /* "gzip, chunked" is compressed as well: any coding but chunked /
             * identity makes the body unreadable */
            uint32_t v = 18;
            while (v < ll) {
                while (v < ll && (line[v] == ' ' || line[v] == '\t' || line[v] == ',')) {
                    v++;
                }
                uint32_t ts = v;
                while (v < ll && line[v] != ',' && line[v] != ' ' && line[v] != '\t' &&
                       line[v] != '\r' && line[v] != ';') {
                    v++;
                }
                uint32_t tl = v - ts;
                if (tl > 0 && !(tl == 7 && ci_starts(line + ts, tl, "chunked")) &&
                    !(tl == 8 && ci_starts(line + ts, tl, "identity"))) {
                    unreadable = 1;
                }
                while (v < ll && line[v] != ',') {          /* skip parameters  */
                    v++;
                }
            }
        } else if (ci_starts(line, ll, "content-length:")) {
            int64_t value = 0;
            int any = 0;
            for (uint32_t v = 15; v < ll; v++) {
                if (pg_is_digit(line[v])) {
                    /* saturate above 32 bits: the caller treats that as
                     * "until the next HTTP message" */
                    value = value > 0xFFFFFFFFLL ? value : value * 10 + (line[v] - '0');
                    any = 1;
                } else if (any) {
                    break;
                }
            }
            if (any) {
                *clen = value;
            }
        }
        i = e + 1;
    }
    return unreadable;
}

/* Unreadable bytes: part of a segment -> '*' in place (pg_sanitize only ever
 * writes '*' / '0'); the whole segment -> res->wipe (the caller zeroes it). */
static void wipe_body(pg_rules_ctx_t *ctx, pg_result_t *res, uint8_t *b, uint32_t n, int whole)
{
    if (n == 0) {
        return;
    }
    if (whole) {
        res->wipe = 1;
    } else {
        memset(b, '*', n);
        res->masked_fields++;
    }
    ctx->counts->decode_errors++;               /* "could not decode: wiped" */
}

/* Length of the complete lines of b[0, n) (up to and with the last '\n'): a
 * header line cut by the segment end is judged in the next segment, whole. */
static uint32_t complete_lines(const uint8_t *b, uint32_t n)
{
    while (n > 0 && b[n - 1] != '\n') {
        n--;
    }
    return n;
}

/* Remember the rest of an unreadable body; a length that does not fit below
 * PG_WIPE_TO_HTTP (once cut to 32 bits: 2^32 + n left n bytes, 2^32 + body
 * none) wipes until the next HTTP message. */
static void set_body_wipe(pg_flow_t *flow, int64_t clen, uint32_t body)
{
    uint64_t rest = (uint64_t)clen > body ? (uint64_t)clen - body : 0u;
    flow->body_wipe = (clen < 0 || rest >= PG_WIPE_TO_HTTP) ? PG_WIPE_TO_HTTP : (uint32_t)rest;
}

/* A segment that continues an HTTP header block (hdr_open). The headers are
 * read over tail || payload, so a header line cut by the segment end
 * ("Content-Encoding: gz" | "ip") is seen whole. When the block ends here
 * and the headers (of this or an earlier segment) make the body unreadable,
 * the body part of the payload is wiped and *len is cut to the headers.
 * Returns 1 if nothing is left to scan. */
static int http_hdr_continue(pg_rules_ctx_t *ctx, pg_result_t *res, pg_flow_t *flow,
                             uint8_t *payload, uint32_t *len)
{
    uint8_t *scratch = ctx->flows->scratch;
    uint32_t tl = flow->tail_len;
    if ((uint64_t)tl + *len > PG_SCRATCH_CAP) {
        tl = 0;
    }
    memcpy(scratch, flow->tail, tl);
    memcpy(scratch + tl, payload, *len);
    uint32_t n = tl + *len;
    uint32_t he = http_header_end(scratch, n);
    int64_t clen;
    int unreadable = http_body_unreadable(scratch, he > 0 ? he : complete_lines(scratch, n),
                                          &clen) || flow->hdr_unread;
    if (clen >= 0) {
        flow->hdr_clen = clen;
    }
    if (he == 0) {
        flow->hdr_unread = (uint8_t)unreadable;
        return 0;
    }
    flow->hdr_open = 0;
    flow->hdr_unread = 0;
    uint32_t hp = he > tl ? he - tl : 0u;       /* header end in the payload */
    if (!unreadable && !looks_wide_text(payload + hp, *len - hp)) {
        return 0;
    }
    uint32_t body = *len - hp;
    wipe_body(ctx, res, payload + hp, body, hp == 0);
    set_body_wipe(flow, flow->hdr_clen, body);
    res->proto = PG_PROTO_HTTP;
    *len = hp;
    return hp == 0;
}

/* --------------------------------------------------------------- text -- */
static void do_text(pg_rules_ctx_t *ctx, pg_result_t *res, pg_flow_t *flow, int cont,
                    uint8_t *payload, uint32_t len, int tcp)
{
    /* rest of an unreadable body from an earlier segment */
    if (flow != NULL && flow->body_wipe != 0) {
        if (starts_http(payload, len)) {
            flow->body_wipe = 0;
        } else {
            uint32_t take = (flow->body_wipe == PG_WIPE_TO_HTTP || flow->body_wipe >= len)
                                ? len : flow->body_wipe;
            wipe_body(ctx, res, payload, take, take == len);
            if (flow->body_wipe != PG_WIPE_TO_HTTP) {
                flow->body_wipe -= take;
            }
            res->proto = PG_PROTO_HTTP;
            if (take == len) {
                flow_clear_state(flow);
                return;
            }
            payload += take;                    /* pipelined: next message   */
            len -= take;
            cont = 0;
            flow_clear_state(flow);
        }
    }
    if (cont && starts_http(payload, len)) {
        cont = 0;                       /* a new HTTP message ends any value  */
    }
    if (starts_http(payload, len)) {
        uint32_t he = http_header_end(payload, len);
        int64_t clen;
        if (flow != NULL) {
            flow->hdr_open = 0;
            flow->hdr_unread = 0;
        }
        if (he == 0 && flow != NULL) {
            /* header block continues in the next segment: keep what the
             * headers so far say (http_hdr_continue reads the rest) */
            flow->hdr_unread = (uint8_t)http_body_unreadable(payload, complete_lines(payload, len),
                                                             &clen);
            flow->hdr_clen = clen;
            flow->hdr_open = 1;
        } else if (he > 0 && (http_body_unreadable(payload, he, &clen) ||
                              looks_wide_text(payload + he, len - he))) {
            /* everything after the headers in this segment is wiped (a
             * pipelined message behind the body too: fail closed); only the
             * headers are scanned below */
            uint32_t body = len - he;
            wipe_body(ctx, res, payload + he, body, 0);
            if (flow != NULL) {
                set_body_wipe(flow, clen, body);
            }
            len = he;
        }
    } else if (cont && flow != NULL && flow->hdr_open) {
        if (http_hdr_continue(ctx, res, flow, payload, &len)) {
            flow_clear_state(flow);
            return;
        }
    }
    pg_app_proto_t cls = classify_text(payload, len);
    if (cls == PG_PROTO_BINARY) {
        res->proto = PG_PROTO_BINARY;
        if (looks_wide_text(payload, len) ||
            (flow != NULL && cont && flow->proto == PG_PROTO_HTTP)) {
            /* UTF-16 / UTF-32 text, or binary inside an HTTP flow (a body whose
             * headers ended in an earlier segment): unreadable -> wiped */
            wipe_body(ctx, res, payload, len, 1);
            if (flow != NULL && flow->proto == PG_PROTO_HTTP) {
                res->proto = PG_PROTO_HTTP;
                flow->body_wipe = PG_WIPE_TO_HTTP;
            }
        }
        if (flow != NULL) {
            flow_clear_state(flow);
        }
        return;
    }
    res->proto = cls;
    if (cont && cls == PG_PROTO_OTHER &&
        (flow->proto == PG_PROTO_HTTP || flow->proto == PG_PROTO_JSON)) {
        res->proto = (pg_app_proto_t)flow->proto;
    }

    pg_scan_t sc;
    if (cont && (flow->tail_len > 0 || flow->open.active) &&
        (uint64_t)flow->tail_len + len <= PG_SCRATCH_CAP) {
        pg_open_t still;
        pg_open_apply(&flow->open, payload, len, &still, ctx, res);
        uint8_t *scratch = ctx->flows->scratch;
        uint32_t tl = flow->tail_len;
        memcpy(scratch, flow->tail, tl);
        memcpy(scratch + tl, payload, len);
        pg_scan_init(&sc, ctx, res, scratch, tl + len, tl, flow->bol0, tcp);
        pg_scan_text(&sc);
        memcpy(payload, scratch + tl, len);
        if (still.active && !sc.open.active) {
            sc.open = still;
        }
        save_tail(flow, scratch, 0, tl + len, &sc.open, flow->bol0);
        return;
    }
    pg_scan_init(&sc, ctx, res, payload, len, 0, 1, tcp);
    pg_scan_text(&sc);
    if (flow != NULL) {
        flow_clear_state(flow);
        save_tail(flow, payload, 0, len, &sc.open, 1);
    }
}

/* --------------------------------------------------------------- MQTT -- */
typedef struct {
    pg_rules_ctx_t *ctx;
    pg_result_t    *res;
    pg_scan_t      *whole;      /* field masking over the whole buffer       */
    pg_scan_t      *sub;        /* text scans of sub-ranges                  */
    uint8_t        *b;
    uint32_t        n, base;
    int             tcp;
    /* state for the next segment */
    uint8_t         mode;
    uint32_t        rem;
    uint32_t        tail_from;
    pg_open_t       open;
} mq_t;

static uint32_t be16(const uint8_t *b)
{
    return ((uint32_t)b[0] << 8) | b[1];
}

static int mq_flags_ok(uint8_t type, uint8_t flags)
{
    switch (type) {
    case 0: case 15: return 0;
    case 3:  return ((flags >> 1) & 3u) != 3u;
    case 6: case 8: case 10: return flags == 2;
    default: return flags == 0;
    }
}

static int mq_len_ok(uint8_t type, uint8_t flags, uint32_t rl)
{
    switch (type) {
    case 1:  return rl >= 10;
    case 2: case 4: case 5: case 6: case 7: case 11: return rl == 2;
    case 3:  return rl >= 2u + (((flags >> 1) & 3u) ? 2u : 0u);
    case 8: case 10: return rl >= 5;
    case 9:  return rl >= 3;
    default: return rl == 0;               /* PINGREQ, PINGRESP, DISCONNECT   */
    }
}

/* Mask an MQTT string field's bytes (length prefix kept). */
static void mq_mask_field(mq_t *m, uint32_t s, uint32_t e, pg_mask_type_t type)
{
    unsigned flags = 0;
    for (uint32_t i = s; i < e && i < m->n; i++) {
        flags |= pg_scan_mask_byte(m->whole, i, '*');
    }
    pg_scan_field_done(m->whole, type, s, flags);
}

/* Text rules over b[s, e): full (with ML) or free-text only. */
static void mq_text(mq_t *m, uint32_t s, uint32_t e, int bol0, int open_end, int full)
{
    if (e > m->n) {
        e = m->n;
    }
    if (e <= s) {
        return;
    }
    uint32_t sub_base = m->base > s ? m->base - s : 0;
    pg_scan_init(m->sub, m->ctx, m->res, m->b + s, e - s, sub_base, bol0, open_end);
    m->sub->topic = (uint8_t)!full;                 /* topic / filter scan     */
    if (full) {
        pg_scan_text(m->sub);
    } else {
        pg_scan_freetext(m->sub);
    }
}

/* The packet starting at pkt runs past the segment end. */
static int mq_incomplete(mq_t *m, uint32_t pkt, uint64_t pkt_end, uint8_t far_mode)
{
    if (m->n - pkt <= PG_TAIL_CAP) {
        m->mode = MQ_REPARSE;
        m->tail_from = pkt;
        return 0;
    }
    if (pkt_end <= m->n) {
        return -1;
    }
    m->mode = far_mode;
    m->rem = (uint32_t)(pkt_end - m->n);
    return 0;
}

static int mq_connect(mq_t *m, uint32_t pkt, uint32_t bs, uint64_t pe)
{
    uint8_t *b = m->b;
    int complete = pe <= m->n;
    uint32_t end = complete ? (uint32_t)pe : m->n;
    if (bs + 2 > end) {
        goto incomplete;
    }
    uint32_t name_len = be16(b + bs);
    if (name_len != 4 && name_len != 6) {
        return -1;
    }
    uint32_t p = bs + 2;
    if (p + name_len + 4 > end) {
        goto incomplete;
    }
    if (memcmp(b + p, name_len == 4 ? "MQTT" : "MQIsdp", name_len) != 0) {
        return -1;
    }
    p += name_len;
    uint8_t level = b[p], cflags = b[p + 1];
    p += 4;
    if ((level != 3 && level != 4) || (cflags & 1u)) {
        return -1;
    }
    int will = (cflags & 0x04u) != 0;
    if (((cflags >> 3) & 3u) == 3u || (!will && (cflags & 0x38u))) {
        return -1;
    }
    /* payload: client id, [will topic, will message], [username], [password] */
    enum { F_ID, F_WILL_TOPIC, F_WILL_MSG, F_USER, F_PASS };
    int present[5] = { 1, will, will, (cflags & 0x80u) != 0, (cflags & 0x40u) != 0 };
    for (int field = 0; field < 5; field++) {
        if (!present[field]) {
            continue;
        }
        if (p + 2 > end) {
            goto incomplete;
        }
        uint32_t fs = p + 2;
        uint64_t fe = (uint64_t)fs + be16(b + p);
        if (fe > pe) {
            return -1;
        }
        uint32_t fend = fe < end ? (uint32_t)fe : end;
        switch (field) {
        case F_ID:         mq_mask_field(m, fs, fend, PG_MASK_ID); break;
        case F_USER:       mq_mask_field(m, fs, fend, PG_MASK_ID); break;
        case F_PASS:       mq_mask_field(m, fs, fend, PG_MASK_PASSWORD); break;
        case F_WILL_TOPIC: mq_text(m, fs, fend, 1, 0, 0); break;
        default:           mq_text(m, fs, fend, 1, 0, 1); break;
        }
        if (fe > end) {
            goto incomplete;
        }
        p = (uint32_t)fe;
    }
    return 0;
incomplete:
    if (complete) {
        return -1;                  /* fields do not fit the remaining length */
    }
    return mq_incomplete(m, pkt, pe, MQ_BODY_MASK);
}

static int mq_publish(mq_t *m, uint32_t pkt, uint32_t bs, uint64_t pe, uint8_t flags)
{
    uint8_t *b = m->b;
    int complete = pe <= m->n;
    uint32_t end = complete ? (uint32_t)pe : m->n;
    uint32_t qos = (flags >> 1) & 3u;
    if (bs + 2 > end) {
        return complete ? -1 : mq_incomplete(m, pkt, pe, MQ_BODY_MASK);
    }
    uint32_t ts = bs + 2;
    uint64_t te = (uint64_t)ts + be16(b + bs);
    uint64_t ps = te + (qos ? 2u : 0u);
    if (ps > pe) {
        return -1;
    }
    if (ps > end) {
        /* header cut by the segment end: mask complete VINs of the topic part
         * that is already here (it is re-parsed with the next segment) */
        mq_text(m, ts, te < end ? (uint32_t)te : end, 1, m->tcp && te >= end, 0);
        return mq_incomplete(m, pkt, pe, MQ_BODY_MASK);
    }
    mq_text(m, ts, (uint32_t)te, 1, 0, 0);          /* VIN-like topic levels  */
    int open_end = !complete && m->tcp;
    mq_text(m, (uint32_t)ps, end, 1, open_end, 1);
    if (!complete) {
        m->mode = MQ_BODY_TEXT;
        m->rem = (uint32_t)(pe - m->n);
        m->tail_from = (uint32_t)ps;
        if (end > ps) {
            m->open = m->sub->open;
        } else {
            memset(&m->open, 0, sizeof(m->open));
        }
    }
    return 0;
}

/* Parse MQTT packets from pos. Returns 0, or -1 on a framing error. */
static int mq_loop(mq_t *m, uint32_t pos)
{
    uint8_t *b = m->b;
    uint32_t n = m->n;
    while (pos < n) {
        uint32_t pkt = pos;
        uint8_t type = b[pos] >> 4, flags = b[pos] & 15u;
        if (!mq_flags_ok(type, flags)) {
            return -1;
        }
        uint32_t rl = 0, mult = 1, vi = pos + 1;
        for (int k = 0;; k++) {
            if (vi >= n) {
                return mq_incomplete(m, pkt, 0, MQ_BODY_MASK);
            }
            uint8_t d = b[vi++];
            rl += (uint32_t)(d & 127u) * mult;
            if (!(d & 128u)) {
                break;
            }
            if (k == 3) {
                return -1;
            }
            mult *= 128u;
        }
        if (!mq_len_ok(type, flags, rl)) {
            return -1;
        }
        uint32_t bs = vi;
        uint64_t pe = (uint64_t)bs + rl;
        int complete = pe <= n;
        int r = 0;
        switch (type) {
        case 1:
            r = mq_connect(m, pkt, bs, pe);
            break;
        case 3:
            r = mq_publish(m, pkt, bs, pe, flags);
            break;
        case 8:
        case 10:                                   /* topic filters          */
            mq_text(m, bs + 2, complete ? (uint32_t)pe : n, 1, 0, 0);
            if (!complete) {
                r = mq_incomplete(m, pkt, pe, MQ_BODY_MASK);
            }
            break;
        default:
            if (!complete) {
                r = mq_incomplete(m, pkt, pe, MQ_BODY_SKIP);
            }
            break;
        }
        if (r < 0) {
            return -1;
        }
        if (!complete) {
            return 0;
        }
        pos = (uint32_t)pe;
    }
    return 0;
}

static void do_mqtt(pg_rules_ctx_t *ctx, pg_result_t *res, pg_flow_t *flow, int cont,
                    uint8_t *payload, uint32_t len, int tcp)
{
    res->proto = PG_PROTO_MQTT;
    uint8_t mode = (cont && flow != NULL) ? flow->mode : MQ_NONE;
    uint8_t *b = payload;
    uint32_t n = len, base = 0;
    if ((mode == MQ_REPARSE || mode == MQ_BODY_TEXT) &&
        (uint64_t)flow->tail_len + len <= PG_SCRATCH_CAP) {
        b = ctx->flows->scratch;
        base = flow->tail_len;
        memcpy(b, flow->tail, base);
        memcpy(b + base, payload, len);
        n = base + len;
    } else if (mode == MQ_REPARSE || mode == MQ_BODY_TEXT) {
        mode = MQ_NONE;
    }

    pg_scan_t whole, sub;
    pg_scan_init(&whole, ctx, res, b, n, base, 1, tcp);
    mq_t m;
    memset(&m, 0, sizeof(m));
    m.ctx = ctx;
    m.res = res;
    m.whole = &whole;
    m.sub = &sub;
    m.b = b;
    m.n = n;
    m.base = base;
    m.tcp = tcp;

    int rc = 0;
    uint32_t pos = 0;
    if (mode >= MQ_BODY_TEXT) {
        uint32_t rem = flow->mqtt_rem;
        uint32_t take = rem < len ? rem : len;
        if (mode == MQ_BODY_TEXT) {
            pg_open_t still;
            pg_open_apply(&flow->open, b + base, take, &still, ctx, res);
            mq_text(&m, 0, base + take, flow->bol0, tcp && rem > take, 1);
            m.open = sub.open.active ? sub.open : still;
        } else if (mode == MQ_BODY_MASK) {
            for (uint32_t i = base; i < base + take; i++) {
                b[i] = '*';
            }
        }
        pos = base + take;
        if (rem > take) {
            m.mode = mode;
            m.rem = rem - take;
            m.tail_from = 0;
        } else {
            rc = mq_loop(&m, pos);
        }
    } else {
        rc = mq_loop(&m, pos);
    }

    if (rc < 0) {
        res->wipe = 1;
        ctx->counts->decode_errors++;
        if (flow != NULL) {
            flow_clear_state(flow);
        }
    } else if (flow != NULL) {
        uint8_t bol = (mode == MQ_BODY_TEXT && m.tail_from == 0) ? flow->bol0 : 1;
        flow_clear_state(flow);
        flow->mode = m.mode;
        flow->mqtt_rem = m.rem;
        if (m.mode == MQ_REPARSE) {
            flow->tail_len = (uint16_t)(n - m.tail_from);
            memcpy(flow->tail, b + m.tail_from, n - m.tail_from);
        } else if (m.mode == MQ_BODY_TEXT) {
            save_tail(flow, b, m.tail_from, n, &m.open, bol);
        }
    }
    if (b != payload) {
        memcpy(payload, b + base, len);
    }
}

/* ---------------------------------------------------------------- DNS --
 * DNS / mDNS / LLMNR over UDP: names are length-prefixed labels, so the
 * text rules (classify_text: binary) never looked at them. A VIN used as a
 * label ("1hgcm82633a004352.fleet.example") is masked with the relaxed,
 * case-insensitive VIN rule of MQTT topics. Found on the Pi under strict.
 * The port alone proves nothing: the payload then goes through do_text like
 * any other UDP payload, so text sent to port 53 / 5353 / 5355 is still
 * masked and wide text still wiped. */
static int dns_port(const pg_pkt_meta_t *meta)
{
    uint16_t s = meta->src_port, d = meta->dst_port;
    return s == 53 || d == 53 || s == 5353 || d == 5353 || s == 5355 || d == 5355;
}

static void do_dns(pg_rules_ctx_t *ctx, pg_result_t *res, uint8_t *payload, uint32_t len)
{
    if (len > 12) {
        pg_scan_t sc;
        pg_scan_init(&sc, ctx, res, payload, len, 0, 1, 0);
        sc.topic = 1;                           /* lower-case VINs as well    */
        pg_scan_names(&sc);
    }
    do_text(ctx, res, NULL, 0, payload, len, 0);
}

/* ---------------------------------------------------------- entry -- */
pg_result_t pg_sanitize(pg_rules_ctx_t *ctx, const pg_pkt_meta_t *meta,
                        uint8_t *payload, uint32_t len)
{
    pg_result_t res;
    memset(&res, 0, sizeof(res));
    res.proto = PG_PROTO_OTHER;
    if (ctx == NULL || ctx->policy == NULL || ctx->counts == NULL ||
        payload == NULL || len == 0) {
        return res;
    }
    int tcp = meta != NULL && meta->l4_proto == 6;
    pg_flow_t *flow = (tcp && ctx->flows != NULL) ? flow_get(ctx->flows, meta) : NULL;
    int inorder = 0, retx = 0;
    if (flow != NULL) {
        if (meta->tcp_flags & TCP_SYN) {
            flow_clear_state(flow);
            flow->tls = 0;
            flow->has_seq = 0;
            flow->body_wipe = 0;
            flow->hdr_open = 0;
            flow->hdr_unread = 0;
        } else if (flow->has_seq) {
            int32_t delta = (int32_t)(meta->tcp_seq - flow->next_seq);
            if (delta == 0) {
                inorder = 1;
            } else if (delta < 0) {
                retx = 1;
            } else {
                flow_clear_state(flow);         /* gap: the context is lost  */
                if (flow->body_wipe != 0 || (flow->hdr_open && flow->hdr_unread)) {
                    flow->body_wipe = PG_WIPE_TO_HTTP;   /* offsets unknown now */
                }
                flow->hdr_open = 0;              /* the header block is lost */
                flow->hdr_unread = 0;
            }
        }
    }
    pg_flow_t *state = retx ? NULL : flow;      /* retransmission: on its own */
    int cont = inorder;

    int mqtt_port = tcp && (meta->src_port == 1883 || meta->dst_port == 1883);
    int tls_port = tcp && (meta->src_port == 443 || meta->dst_port == 443 ||
                           meta->src_port == 8883 || meta->dst_port == 8883);
    int mqtt_cont = cont && flow->mode != MQ_NONE;

    if ((flow != NULL && flow->tls) || tls_port ||
        (!mqtt_cont && is_tls_record(payload, len))) {
        res.proto = PG_PROTO_TLS;
        if (state != NULL) {
            state->tls = 1;
            flow_clear_state(state);
        }
        if (ctx->policy->tls_drop) {
            res.wipe = 1;
            ctx->counts->tls_dropped++;
        }
    } else if (mqtt_port) {
        do_mqtt(ctx, &res, state, cont, payload, len, tcp);
    } else if (retx && flow->body_wipe != 0 && !starts_http(payload, len)) {
        wipe_body(ctx, &res, payload, len, 1);  /* resent part of a wiped body */
        res.proto = PG_PROTO_HTTP;
    } else if (!tcp && meta != NULL && dns_port(meta)) {
        do_dns(ctx, &res, payload, len);
    } else {
        do_text(ctx, &res, state, cont, payload, len, tcp);
    }

    if (flow != NULL) {
        if (!retx) {
            flow->next_seq = meta->tcp_seq + len +
                             ((meta->tcp_flags & (TCP_SYN | TCP_FIN)) ? 1u : 0u);
            flow->has_seq = 1;
            flow->proto = (uint8_t)res.proto;
        }
        if (meta->tcp_flags & (TCP_FIN | TCP_RST)) {
            memset(flow, 0, sizeof(*flow));
        }
    }
    return res;
}

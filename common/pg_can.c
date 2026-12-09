/*
 * pg_can.c
 * ----------------------------------------------------------------------------
 * PrivGate CAN sanitizer (see pg_can.h for the record layout and the rules).
 *
 * Order of decisions for one record:
 *   1. header invalid            -> keep 8-byte header, wipe the data
 *   2. error frame / RTR         -> nothing to mask (error info / no data)
 *   3. per-id rule               -> safe / gps_e7 / id / token / wipe
 *   4. ISO-TP diagnostic id      -> OBD-II / UDS VIN, SecurityAccess seed/key
 *   5. 29-bit id (J1939)         -> Vehicle Position, TP (VIN, driver id)
 *   6. anything else             -> kept, or wiped under strict
 *   always: bytes after `len` (record padding) are zeroed
 *
 * ISO-TP and J1939 TP messages are masked while they stream: the Single or
 * First Frame (TP.CM for J1939) decides which message offsets are secret,
 * and every following frame masks the bytes that fall in that range. The
 * ring is processed in capture order, so nothing is ever patched after it
 * was written. Pure C99, no allocation after pg_can_state_create().
 * ----------------------------------------------------------------------------
 */
#include <stdlib.h>
#include <string.h>
#include "pg_can.h"

#define VIN_LEN             17u
#define MASK_STAR           '*'
#define MASK_ZERO           0x00
#define J1939_PGN_TP_CM     0x00EC00u   /* 60416 transport connection mgmt  */
#define J1939_PGN_TP_DT     0x00EB00u   /* 60160 transport data             */
#define J1939_PGN_VIN       0x00FEECu   /* 65260 vehicle identification     */
#define J1939_PGN_DRIVER_ID 0x00FE6Bu   /* 65131 driver's identification    */
#define J1939_PGN_VP        0x00FEF3u   /* 65267 vehicle position           */
#define J1939_NA_U32        0xFFFFFFFFu
#define J1939_POS_OFFSET    2100000000ll /* -210 deg at 1e-7 deg/bit        */
#define ID_BINS             1024u

/* What a message range is masked as. */
typedef struct {
    uint32_t a, b;          /* message offsets [a, b) are secret             */
    uint8_t  fill;          /* '*' (text) or 0 (binary)                      */
    uint8_t  type;          /* pg_mask_type_t, PG_MASK_COUNT = nothing       */
} mask_plan_t;

typedef struct {
    uint8_t     used, ext, broken;
    uint8_t     next_sn;
    uint32_t    id;
    uint32_t    total, off;
    uint64_t    last_ns;
    mask_plan_t plan;
} isotp_flow_t;

typedef struct {
    uint8_t     used, broken;
    uint8_t     sa, da;
    uint32_t    size, off;
    uint32_t    next_seq;
    uint64_t    last_ns;
    mask_plan_t plan;
} j1939_session_t;

struct pg_can_state {
    pg_can_rule_t   rules[PG_CAN_MAX_RULES];
    int             nrules;
    isotp_flow_t    flows[PG_CAN_ISOTP_FLOWS];
    j1939_session_t sessions[PG_CAN_J1939_SESSIONS];
    uint8_t         id_bins[ID_BINS / 8u];
};

/* Built-in rules for the PrivGate bench (tools/can_sim.py, tools/canlib.py).
 * A rules file given with --can-rules replaces them. */
static const pg_can_rule_t builtin_rules[] = {
    { 0x0C4u, 0, PG_CAN_ACT_SAFE,   0, 0 },   /* speed / rpm                 */
    { 0x3E8u, 0, PG_CAN_ACT_GPS_E7, 0, 0 },   /* GNSS lat / lon, 1e-7 deg    */
    { 0x3E9u, 0, PG_CAN_ACT_SAFE,   0, 0 },   /* odometer / fuel             */
    { 0x5A0u, 0, PG_CAN_ACT_ID,     0, 0 },   /* driver id card, 8 ASCII     */
};

/* J1939 PGNs that carry no personal data (allow-list for strict). */
static const uint32_t safe_pgns[] = {
    0x00F004u,  /* 61444 EEC1 engine speed                                  */
    0x00FEF1u,  /* 65265 CCVS wheel speed                                   */
    0x00FEEEu,  /* 65262 ET1 engine temperature                             */
    0x00FEEFu,  /* 65263 EFL/P1 fluid levels                                */
    0x00FEF2u,  /* 65266 LFE fuel economy                                   */
    0x00FEE0u,  /* 65248 VD vehicle distance                                */
    0x00FEE5u,  /* 65253 HOURS engine hours                                 */
    0x00EA00u,  /* 59904 request                                            */
    0x00E800u,  /* 59392 acknowledgement                                    */
    0x00EE00u,  /* 60928 address claimed (ECU NAME, not a person)           */
};

static const uint8_t fd_lengths[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64 };

/* ------------------------------------------------------------- helpers -- */
static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

const char *pg_can_kind_name(pg_can_kind_t kind)
{
    static const char *const names[PG_CAN_KIND_COUNT] =
        { "CAN", "ISO-TP", "J1939", "CAN-ERR", "CAN-BAD" };
    return (int)kind >= 0 && kind < PG_CAN_KIND_COUNT ? names[kind] : "?";
}

const char *pg_can_action_name(pg_can_action_t action)
{
    static const char *const names[PG_CAN_ACT_COUNT] =
        { "safe", "gps_e7", "id", "token", "wipe" };
    return (int)action >= 0 && action < PG_CAN_ACT_COUNT ? names[action] : "?";
}

uint32_t pg_can_j1939_pgn(uint32_t id29)
{
    uint32_t pgn = (id29 >> 8) & 0x3FFFFu;          /* EDP, DP, PF, PS      */
    if (((pgn >> 8) & 0xFFu) < 240u) {
        pgn &= 0x3FF00u;                             /* PDU1: PS = dest addr */
    }
    return pgn;
}

int32_t pg_can_quantize_e7(int32_t value, int decimals)
{
    if (decimals < 0) {
        return 0;
    }
    if (decimals >= 7) {
        return value;
    }
    int32_t step = 1;
    for (int k = decimals; k < 7; k++) {
        step *= 10;
    }
    return (value / step) * step;                    /* toward zero           */
}

void pg_can_put_header(uint8_t hdr[8], uint32_t id, int ext, int rtr, int err,
                       uint8_t len, uint8_t fd_flags)
{
    uint32_t word = ext ? ((id & PG_CAN_EFF_MASK) | PG_CAN_EFF_FLAG) : (id & PG_CAN_SFF_MASK);
    if (rtr) {
        word |= PG_CAN_RTR_FLAG;
    }
    if (err) {
        word |= PG_CAN_ERR_FLAG;
    }
    hdr[0] = (uint8_t)(word >> 24);
    hdr[1] = (uint8_t)(word >> 16);
    hdr[2] = (uint8_t)(word >> 8);
    hdr[3] = (uint8_t)word;
    hdr[4] = len;
    hdr[5] = fd_flags;
    hdr[6] = 0;
    hdr[7] = 0;
}

int pg_can_parse(const uint8_t *rec, uint32_t caplen, pg_can_hdr_t *out)
{
    memset(out, 0, sizeof(*out));
    if (rec == NULL || caplen < PG_CAN_HDR_LEN) {
        return -1;
    }
    uint32_t word = rd_be32(rec);
    uint8_t len = rec[4], flags = rec[5];
    out->ext = (word & PG_CAN_EFF_FLAG) ? 1 : 0;
    out->rtr = (word & PG_CAN_RTR_FLAG) ? 1 : 0;
    out->err = (word & PG_CAN_ERR_FLAG) ? 1 : 0;
    out->id  = out->ext ? (word & PG_CAN_EFF_MASK) : (word & PG_CAN_SFF_MASK);
    out->fd_flags = flags;
    if (len & 0x80u) {
        return -1;                               /* CAN XL: not supported    */
    }
    if (!out->ext && (word & PG_CAN_EFF_MASK & ~PG_CAN_SFF_MASK) != 0) {
        return -1;                               /* 11-bit id with high bits */
    }
    if (rec[6] != 0) {
        return -1;                               /* reserved byte            */
    }
    out->fd = (flags & PG_CANFD_FDF) || caplen == PG_CAN_FD_MTU || len > 8u;
    if (len > 8u && !((flags & PG_CANFD_FDF) || caplen == PG_CAN_FD_MTU)) {
        return -1;
    }
    if (out->fd) {
        int valid = 0;
        for (unsigned k = 0; k < sizeof(fd_lengths); k++) {
            valid |= fd_lengths[k] == len;
        }
        if (!valid || out->rtr) {
            return -1;                           /* FD has no remote frames  */
        }
    }
    if ((uint32_t)PG_CAN_HDR_LEN + len > caplen) {
        return -1;                               /* record shorter than len  */
    }
    out->len = out->rtr ? 0 : len;
    return 0;
}

/* -------------------------------------------------------------- state -- */
pg_can_state_t *pg_can_state_create(void)
{
    pg_can_state_t *state = calloc(1, sizeof(*state));
    if (state == NULL) {
        return NULL;
    }
    for (unsigned k = 0; k < sizeof(builtin_rules) / sizeof(builtin_rules[0]); k++) {
        state->rules[state->nrules++] = builtin_rules[k];
    }
    return state;
}

void pg_can_state_destroy(pg_can_state_t *state)
{
    free(state);
}

void pg_can_state_reset(pg_can_state_t *state)
{
    if (state != NULL) {
        memset(state->flows, 0, sizeof(state->flows));
        memset(state->sessions, 0, sizeof(state->sessions));
    }
}

void pg_can_rules_clear(pg_can_state_t *state)
{
    if (state != NULL) {
        state->nrules = 0;
    }
}

int pg_can_rule_count(const pg_can_state_t *state)
{
    return state != NULL ? state->nrules : 0;
}

int pg_can_rule_add(pg_can_state_t *state, const pg_can_rule_t *rule)
{
    if (state == NULL || rule == NULL || rule->action >= PG_CAN_ACT_COUNT ||
        rule->start >= PG_CAN_MAX_DATA ||
        rule->id > (rule->ext ? PG_CAN_EFF_MASK : PG_CAN_SFF_MASK)) {
        return -1;
    }
    for (int k = 0; k < state->nrules; k++) {        /* replace same id      */
        if (state->rules[k].id == rule->id && state->rules[k].ext == rule->ext) {
            state->rules[k] = *rule;
            return 0;
        }
    }
    if (state->nrules >= PG_CAN_MAX_RULES) {
        return -1;
    }
    state->rules[state->nrules++] = *rule;
    return 0;
}

/* Parse an unsigned number (hex with 0x, else decimal) at *p. */
static int parse_number(const char **p, uint32_t *out)
{
    const char *s = *p;
    uint32_t value = 0;
    int digits = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        for (;; s++, digits++) {
            int d;
            if (*s >= '0' && *s <= '9')      d = *s - '0';
            else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
            else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
            else break;
            if (value > 0x0FFFFFFFu) return -1;
            value = value * 16u + (uint32_t)d;
        }
    } else {
        for (; *s >= '0' && *s <= '9'; s++, digits++) {
            if (value > 429496728u) return -1;
            value = value * 10u + (uint32_t)(*s - '0');
        }
    }
    if (digits == 0) {
        return -1;
    }
    *p = s;
    *out = value;
    return 0;
}

static void skip_blanks(const char **p)
{
    while (**p == ' ' || **p == '\t' || **p == '\r') {
        (*p)++;
    }
}

/* Read one word into buf (lower case). Returns its length. */
static size_t read_word(const char **p, char *buf, size_t size)
{
    size_t n = 0;
    while (**p != '\0' && **p != ' ' && **p != '\t' && **p != '\r' &&
           **p != '\n' && **p != '#') {
        char c = **p;
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
        }
        if (n + 1 < size) {
            buf[n++] = c;
        }
        (*p)++;
    }
    buf[n < size ? n : size - 1] = '\0';
    return n;
}

int pg_can_rules_parse(pg_can_state_t *state, const char *text)
{
    if (state == NULL || text == NULL) {
        return -1;
    }
    int added = 0, line = 0;
    const char *p = text;
    while (*p != '\0') {
        line++;
        skip_blanks(&p);
        if (*p == '#' || *p == '\n' || *p == '\0') {
            while (*p != '\0' && *p != '\n') p++;
            if (*p == '\n') p++;
            continue;
        }
        pg_can_rule_t rule;
        memset(&rule, 0, sizeof(rule));
        uint32_t id, number;
        char word[16];
        if (parse_number(&p, &id) != 0) {
            return -line;
        }
        skip_blanks(&p);
        read_word(&p, word, sizeof(word));
        if (strcmp(word, "ext") == 0 || strcmp(word, "std") == 0) {
            rule.ext = word[0] == 'e';
            skip_blanks(&p);
            read_word(&p, word, sizeof(word));
        } else {
            rule.ext = id > PG_CAN_SFF_MASK;
        }
        rule.id = id;
        int action = -1;
        for (int a = 0; a < PG_CAN_ACT_COUNT; a++) {
            if (strcmp(word, pg_can_action_name((pg_can_action_t)a)) == 0) {
                action = a;
            }
        }
        if (action < 0) {
            return -line;
        }
        rule.action = (uint8_t)action;
        skip_blanks(&p);
        if (*p >= '0' && *p <= '9') {
            if (parse_number(&p, &number) != 0 || number >= PG_CAN_MAX_DATA) {
                return -line;
            }
            rule.start = (uint8_t)number;
            skip_blanks(&p);
            if (*p >= '0' && *p <= '9') {
                if (parse_number(&p, &number) != 0 || number > PG_CAN_MAX_DATA) {
                    return -line;
                }
                rule.len = (uint8_t)number;
                skip_blanks(&p);
            }
        }
        if (*p != '\0' && *p != '\n' && *p != '#') {
            return -line;                            /* trailing garbage     */
        }
        if (pg_can_rule_add(state, &rule) != 0) {
            return -line;
        }
        added++;
        while (*p != '\0' && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    return added;
}

static const pg_can_rule_t *rule_find(const pg_can_state_t *state, uint32_t id, int ext)
{
    for (int k = 0; k < state->nrules; k++) {
        if (state->rules[k].id == id && state->rules[k].ext == (uint8_t)ext) {
            return &state->rules[k];
        }
    }
    return NULL;
}

static void note_id(pg_can_state_t *state, pg_can_counts_t *can, uint32_t id, int ext)
{
    uint32_t h = (id * 2654435761u) ^ (ext ? 0x9E37u : 0u);
    h = (h >> 16) % ID_BINS;
    uint8_t bit = (uint8_t)(1u << (h & 7u));
    if (!(state->id_bins[h >> 3] & bit)) {
        state->id_bins[h >> 3] |= bit;
        can->ids_seen++;
    }
}

/* ------------------------------------------------------------ masking -- */
/* Mask bytes of chunk (message offsets [off, off+n)) that fall in plan. */
static uint32_t apply_plan(const mask_plan_t *plan, uint8_t *chunk, uint32_t n, uint32_t off)
{
    uint32_t changed = 0;
    if (plan->type >= PG_MASK_COUNT) {
        return 0;
    }
    for (uint32_t k = 0; k < n; k++) {
        uint32_t o = off + k;
        if (o >= plan->a && o < plan->b && chunk[k] != plan->fill) {
            chunk[k] = plan->fill;
            changed++;
        }
    }
    return changed;
}

/* Decide what is secret in a diagnostic message from its first bytes. */
static mask_plan_t plan_diag(const pg_policy_t *policy, const uint8_t *head,
                             uint32_t have, uint32_t total)
{
    mask_plan_t plan = { 0, 0, MASK_STAR, PG_MASK_COUNT };
    uint32_t vin_at = 0;
    if (have >= 2 && head[0] == 0x49 && head[1] == 0x02) {
        vin_at = 3;                                   /* 49 02 01 VIN        */
    } else if (have >= 3 && (head[0] == 0x62 || head[0] == 0x2E) &&
               head[1] == 0xF1 && head[2] == 0x90) {
        vin_at = 3;                                   /* 62/2E F1 90 VIN     */
    } else if (have >= 2 && ((head[0] == 0x67 && (head[1] & 1u)) ||
                             (head[0] == 0x27 && head[1] != 0 && !(head[1] & 1u)))) {
        plan.a = 2;                                   /* seed / key bytes    */
        plan.b = total;
        plan.fill = MASK_ZERO;
        plan.type = plan.b > plan.a ? PG_MASK_TOKEN : PG_MASK_COUNT;
        return plan;
    }
    if (vin_at != 0 && total > vin_at) {
        plan.a = vin_at + (policy->vin_mode == PG_VIN_KEEP_WMI ? 3u : 0u);
        plan.b = vin_at + VIN_LEN;
        if (plan.b > total) {
            plan.b = total;
        }
        plan.type = plan.b > plan.a ? PG_MASK_VIN : PG_MASK_COUNT;
    }
    return plan;
}

static void count_plan(const mask_plan_t *plan, pg_counts_t *counts, pg_can_result_t *res)
{
    if (plan->type < PG_MASK_COUNT) {
        counts->masked[plan->type]++;
        res->masked_fields++;
    }
}

static int is_diag_id(uint32_t id, int ext)
{
    if (!ext) {
        return id >= 0x700u && id <= 0x7FFu;
    }
    uint32_t pf = (id >> 16) & 0xFFu;
    return pf == 0xDAu || pf == 0xDBu;                /* ISO 15765-4 29-bit  */
}

static isotp_flow_t *flow_find(pg_can_state_t *state, uint32_t id, int ext)
{
    for (int k = 0; k < PG_CAN_ISOTP_FLOWS; k++) {
        isotp_flow_t *f = &state->flows[k];
        if (f->used && f->id == id && f->ext == (uint8_t)ext) {
            return f;
        }
    }
    return NULL;
}

static isotp_flow_t *flow_new(pg_can_state_t *state, uint32_t id, int ext)
{
    isotp_flow_t *slot = flow_find(state, id, ext), *oldest = &state->flows[0];
    if (slot == NULL) {
        for (int k = 0; k < PG_CAN_ISOTP_FLOWS && slot == NULL; k++) {
            if (!state->flows[k].used) {
                slot = &state->flows[k];
            } else if (state->flows[k].last_ns < oldest->last_ns) {
                oldest = &state->flows[k];
            }
        }
        if (slot == NULL) {
            slot = oldest;                 /* evicted flow's CFs will be wiped */
        }
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    slot->id   = id;
    slot->ext  = (uint8_t)ext;
    return slot;
}

/* Wipe data bytes from `from` on (fail closed). */
static uint32_t wipe_data(uint8_t *data, uint32_t len, uint32_t from)
{
    uint32_t changed = 0;
    for (uint32_t k = from; k < len; k++) {
        if (data[k] != 0) {
            data[k] = 0;
            changed++;
        }
    }
    return changed;
}

static void do_isotp(pg_can_state_t *state, const pg_policy_t *policy, pg_counts_t *counts,
                     pg_can_counts_t *can, const pg_can_hdr_t *h, uint8_t *data,
                     uint64_t ts_ns, pg_can_result_t *res)
{
    uint32_t n = h->len;
    res->kind = PG_CAN_KIND_ISOTP;
    if (n == 0) {
        return;
    }
    uint8_t pci = data[0] >> 4;
    if (pci == 0) {                                          /* Single Frame */
        uint32_t sl = data[0] & 0x0Fu, start = 1;
        if (sl == 0 && n > 8u) {
            sl = n > 1 ? data[1] : 0;                        /* CAN FD escape */
            start = 2;
        }
        isotp_flow_t *old = flow_find(state, h->id, h->ext);
        if (old != NULL) {
            old->used = 0;                                   /* SF ends it   */
        }
        if (sl == 0 || start + sl > n) {
            can->isotp_errors++;
            res->masked_bytes += wipe_data(data, n, 1);
            res->wiped = 1;
            return;
        }
        can->isotp_msgs++;
        mask_plan_t plan = plan_diag(policy, data + start, sl, sl);
        res->masked_bytes += apply_plan(&plan, data + start, sl, 0);
        count_plan(&plan, counts, res);
    } else if (pci == 1) {                                   /* First Frame  */
        if (n < 2) {
            can->isotp_errors++;
            res->masked_bytes += wipe_data(data, n, 1);
            res->wiped = 1;
            return;
        }
        uint32_t total = ((uint32_t)(data[0] & 0x0Fu) << 8) | data[1], start = 2;
        if (total == 0 && n >= 6) {
            total = rd_be32(data + 2);                       /* > 4095 bytes */
            start = 6;
        }
        if (total == 0 || start >= n) {
            can->isotp_errors++;
            res->masked_bytes += wipe_data(data, n, 2);
            res->wiped = 1;
            return;
        }
        uint32_t chunk = n - start < total ? n - start : total;
        isotp_flow_t *f = flow_new(state, h->id, h->ext);
        f->total   = total;
        f->off     = chunk;
        f->next_sn = 1;
        f->last_ns = ts_ns;
        f->plan    = plan_diag(policy, data + start, chunk, total);
        can->isotp_msgs++;
        res->masked_bytes += apply_plan(&f->plan, data + start, chunk, 0);
        count_plan(&f->plan, counts, res);
    } else if (pci == 2) {                                   /* Consecutive  */
        uint8_t sn = data[0] & 0x0Fu;
        isotp_flow_t *f = flow_find(state, h->id, h->ext);
        if (f == NULL || f->broken || sn != f->next_sn ||
            (ts_ns > f->last_ns && ts_ns - f->last_ns > PG_CAN_ISOTP_TIMEOUT_NS)) {
            if (f != NULL) {
                f->broken = 1;                               /* until SF/FF  */
            }
            can->isotp_errors++;
            res->masked_bytes += wipe_data(data, n, 1);
            res->wiped = 1;
            return;
        }
        uint32_t left = f->total - f->off;
        uint32_t chunk = n - 1 < left ? n - 1 : left;
        res->masked_bytes += apply_plan(&f->plan, data + 1, chunk, f->off);
        f->off    += chunk;
        f->next_sn = (uint8_t)((sn + 1u) & 0x0Fu);
        f->last_ns = ts_ns;
        if (f->off >= f->total) {
            f->used = 0;                                     /* complete     */
        }
    } else if (pci == 3) {
        /* Flow Control: no payload data */
    } else {
        can->isotp_errors++;                                 /* bad PCI      */
        res->masked_bytes += wipe_data(data, n, 1);
        res->wiped = 1;
    }
}

static j1939_session_t *session_find(pg_can_state_t *state, uint8_t sa, uint8_t da)
{
    for (int k = 0; k < PG_CAN_J1939_SESSIONS; k++) {
        j1939_session_t *s = &state->sessions[k];
        if (s->used && s->sa == sa && s->da == da) {
            return s;
        }
    }
    return NULL;
}

static j1939_session_t *session_new(pg_can_state_t *state, uint8_t sa, uint8_t da)
{
    j1939_session_t *slot = session_find(state, sa, da), *oldest = &state->sessions[0];
    if (slot == NULL) {
        for (int k = 0; k < PG_CAN_J1939_SESSIONS && slot == NULL; k++) {
            if (!state->sessions[k].used) {
                slot = &state->sessions[k];
            } else if (state->sessions[k].last_ns < oldest->last_ns) {
                oldest = &state->sessions[k];
            }
        }
        if (slot == NULL) {
            slot = oldest;
        }
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    slot->sa = sa;
    slot->da = da;
    return slot;
}

static int pgn_is_safe(uint32_t pgn)
{
    for (unsigned k = 0; k < sizeof(safe_pgns) / sizeof(safe_pgns[0]); k++) {
        if (safe_pgns[k] == pgn) {
            return 1;
        }
    }
    return 0;
}

/* Returns 1 if the frame was a known J1939 PGN (handled), 0 if unknown. */
static int do_j1939(pg_can_state_t *state, const pg_policy_t *policy, pg_counts_t *counts,
                    pg_can_counts_t *can, const pg_can_hdr_t *h, uint8_t *data,
                    uint64_t ts_ns, pg_can_result_t *res)
{
    uint32_t pgn = pg_can_j1939_pgn(h->id);
    uint8_t  pf  = (uint8_t)(h->id >> 16), sa = (uint8_t)h->id;
    uint8_t  da  = pf < 240u ? (uint8_t)(h->id >> 8) : 0xFFu;
    uint32_t n   = h->len;
    res->kind = PG_CAN_KIND_J1939;

    if (pgn == J1939_PGN_TP_CM) {
        if (n < 8) {
            can->malformed++;
            res->masked_bytes += wipe_data(data, n, 0);
            res->wiped = 1;
            return 1;
        }
        uint8_t ctrl = data[0];
        if (ctrl == 0x20u || ctrl == 0x10u) {                /* BAM / RTS    */
            j1939_session_t *s = session_new(state, sa, da);
            uint32_t tpgn = (uint32_t)data[5] | ((uint32_t)data[6] << 8) |
                            ((uint32_t)data[7] << 16);
            s->size     = (uint32_t)data[1] | ((uint32_t)data[2] << 8);
            s->next_seq = 1;
            s->last_ns  = ts_ns;
            s->plan.fill = MASK_STAR;
            s->plan.type = PG_MASK_COUNT;
            if (tpgn == J1939_PGN_VIN) {
                s->plan.a = policy->vin_mode == PG_VIN_KEEP_WMI ? 3u : 0u;
                s->plan.b = VIN_LEN < s->size ? VIN_LEN : s->size;
                s->plan.type = PG_MASK_VIN;
            } else if (tpgn == J1939_PGN_DRIVER_ID) {
                s->plan.a = 0;
                s->plan.b = s->size;
                s->plan.type = PG_MASK_ID;
            } else if (!pgn_is_safe(tpgn) && policy->can_unknown_wipe) {
                s->plan.a = 0;                               /* strict: wipe */
                s->plan.b = s->size;
                s->plan.fill = MASK_ZERO;
                s->plan.type = PG_MASK_COUNT;
                s->broken = 2;                               /* 2 = wipe all */
            }
            can->j1939_tp_msgs++;
            count_plan(&s->plan, counts, res);
        } else if (ctrl == 0xFFu || ctrl == 0x13u) {         /* abort / EOM  */
            j1939_session_t *s = session_find(state, sa, da);
            if (s == NULL) {
                s = session_find(state, da, sa);             /* ack from dest */
            }
            if (s != NULL) {
                s->used = 0;
            }
        }
        return 1;                                            /* CM: no data  */
    }
    if (pgn == J1939_PGN_TP_DT) {
        j1939_session_t *s = session_find(state, sa, da);
        if (n < 1) {
            return 1;
        }
        uint32_t seq = data[0];
        if (s == NULL || s->broken == 1 || seq != s->next_seq ||
            (ts_ns > s->last_ns && ts_ns - s->last_ns > PG_CAN_ISOTP_TIMEOUT_NS)) {
            if (s != NULL) {
                s->broken = 1;
            }
            can->isotp_errors++;
            res->masked_bytes += wipe_data(data, n, 1);
            res->wiped = 1;
            return 1;
        }
        uint32_t off = (seq - 1u) * 7u;
        uint32_t left = s->size > off ? s->size - off : 0;
        uint32_t chunk = n - 1 < left ? n - 1 : left;
        if (s->broken == 2) {
            res->masked_bytes += wipe_data(data, 1 + chunk, 1);
            res->wiped = 1;
            can->unknown_wiped++;
        } else {
            res->masked_bytes += apply_plan(&s->plan, data + 1, chunk, off);
        }
        s->next_seq = seq + 1u;
        s->last_ns  = ts_ns;
        if (off + chunk >= s->size) {
            s->used = 0;
        }
        return 1;
    }
    if (pgn == J1939_PGN_VP) {
        if (n < 8) {
            can->malformed++;
            res->masked_bytes += wipe_data(data, n, 0);
            res->wiped = 1;
            return 1;
        }
        for (int half = 0; half < 2; half++) {
            uint8_t *p = data + half * 4;
            uint32_t raw = rd_le32(p);
            if (raw == J1939_NA_U32) {
                continue;
            }
            uint32_t out;
            if (policy->gps_decimals < 0) {
                out = J1939_NA_U32;
            } else {
                int64_t v = (int64_t)raw - J1939_POS_OFFSET;
                int64_t step = 1;
                for (int k = policy->gps_decimals; k < 7; k++) {
                    step *= 10;
                }
                v = (v / step) * step;
                out = (uint32_t)(v + J1939_POS_OFFSET);
            }
            if (out != raw) {
                uint8_t before[4];
                memcpy(before, p, 4);
                wr_le32(p, out);
                for (int k = 0; k < 4; k++) {
                    res->masked_bytes += before[k] != p[k];
                }
                counts->masked[PG_MASK_GPS]++;
                res->masked_fields++;
            }
        }
        return 1;
    }
    if (pgn_is_safe(pgn)) {
        return 1;
    }
    return 0;
}

static void do_rule(const pg_can_rule_t *rule, const pg_policy_t *policy, pg_counts_t *counts,
                    uint8_t *data, uint32_t n, pg_can_result_t *res)
{
    uint32_t start = rule->start, end = rule->len ? (uint32_t)rule->start + rule->len : n;
    if (end > n) {
        end = n;
    }
    switch (rule->action) {
    case PG_CAN_ACT_SAFE:
        break;
    case PG_CAN_ACT_GPS_E7: {
        for (uint32_t at = 0; at + 4 <= n && at < 8; at += 4) {
            int32_t v = (int32_t)rd_le32(data + at);
            int32_t q = pg_can_quantize_e7(v, policy->gps_decimals);
            if (q != v) {
                uint8_t before[4];
                memcpy(before, data + at, 4);
                wr_le32(data + at, (uint32_t)q);
                for (int k = 0; k < 4; k++) {
                    res->masked_bytes += before[k] != data[at + k];
                }
                counts->masked[PG_MASK_GPS]++;
                res->masked_fields++;
            }
        }
        break;
    }
    case PG_CAN_ACT_ID:
    case PG_CAN_ACT_TOKEN: {
        uint8_t fill = rule->action == PG_CAN_ACT_ID ? MASK_STAR : MASK_ZERO;
        uint32_t changed = 0;
        for (uint32_t k = start; k < end; k++) {
            if (data[k] != fill) {
                data[k] = fill;
                changed++;
            }
        }
        if (end > start) {
            counts->masked[rule->action == PG_CAN_ACT_ID ? PG_MASK_ID : PG_MASK_TOKEN]++;
            res->masked_fields++;
        }
        res->masked_bytes += changed;
        break;
    }
    case PG_CAN_ACT_WIPE:
    default:
        res->masked_bytes += wipe_data(data, n, 0);
        res->wiped = 1;
        break;
    }
}

pg_can_result_t pg_can_sanitize(pg_can_state_t *state, const pg_policy_t *policy,
                                pg_counts_t *counts, pg_can_counts_t *can,
                                uint8_t *rec, uint32_t caplen, uint64_t ts_ns)
{
    pg_can_result_t res;
    memset(&res, 0, sizeof(res));
    res.kind = PG_CAN_KIND_RAW;
    can->frames++;

    pg_can_hdr_t h;
    if (pg_can_parse(rec, caplen, &h) != 0) {
        can->malformed++;
        can->by_kind[PG_CAN_KIND_BAD]++;
        res.kind = PG_CAN_KIND_BAD;
        res.wiped = 1;
        if (caplen < PG_CAN_HDR_LEN) {
            res.masked_bytes += wipe_data(rec, caplen, 0);
        } else {
            res.masked_bytes += wipe_data(rec, caplen, PG_CAN_HDR_LEN);
        }
        can->masked_bytes += res.masked_bytes;
        return res;
    }
    uint8_t *data = rec + PG_CAN_HDR_LEN;
    uint32_t n = h.len;
    note_id(state, can, h.id, h.ext);
    can->ext_ids    += h.ext;
    can->fd_frames  += h.fd;
    can->rtr_frames += h.rtr;

    if (h.err) {
        res.kind = PG_CAN_KIND_ERROR;                 /* bus error info only  */
    } else if (h.rtr || n == 0) {
        res.kind = h.ext ? PG_CAN_KIND_J1939 : PG_CAN_KIND_RAW;
    } else {
        const pg_can_rule_t *rule = rule_find(state, h.id, h.ext);
        if (rule != NULL) {
            do_rule(rule, policy, counts, data, n, &res);
        } else if (is_diag_id(h.id, h.ext)) {
            do_isotp(state, policy, counts, can, &h, data, ts_ns, &res);
        } else if (h.ext && do_j1939(state, policy, counts, can, &h, data, ts_ns, &res)) {
            /* handled */
        } else if (policy->can_unknown_wipe) {
            res.masked_bytes += wipe_data(data, n, 0);
            res.wiped = 1;
            can->unknown_wiped++;
        }
    }
    /* record padding after `len` (e.g. classic 16-byte records) */
    uint32_t end = PG_CAN_HDR_LEN + (h.rtr ? 0u : n);
    for (uint32_t k = end; k < caplen; k++) {
        rec[k] = 0;
    }
    can->by_kind[res.kind]++;
    can->masked_bytes += res.masked_bytes;
    return res;
}

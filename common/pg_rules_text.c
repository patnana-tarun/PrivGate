/*
 * pg_rules_text.c
 * ----------------------------------------------------------------------------
 * Text scanner of the PrivGate rules engine (see pg_rules.h, pg_rules_int.h).
 * Works IN PLACE and keeps the length: masked bytes become '*' (text, JSON
 * strings) or '0' (digits of JSON numbers, so the number stays a number).
 *
 * One scan = three passes over b[0, n):
 *   1. key rules, left to right, member by member (robust to partial data):
 *        - "Name: value" lines (HTTP headers: Authorization, Cookie, X-Api-Key,
 *          multipart Content-Disposition name="password" ...)
 *        - "key": value JSON members (also \"key\": inside a JSON string)
 *        - key=value form / query / cookie pairs
 *      A key only matches as a whole word (it is read from a boundary
 *      character to its end, so "compass" and "bypass" are not "pass").
 *      Keys are compared case-insensitively with '-' == '_', on their last
 *      component (user[password], auth.token). Values of sensitive keys are
 *      masked by the key family's rule; other values become ML candidates.
 *   2. free-text detectors: e-mail local parts (also %40), +country phone
 *      numbers, Luhn-valid card numbers (keep last 4), VINs (keep the maker
 *      code per policy), "lat,lon" coordinate pairs.
 *   3. ML stage: every candidate not masked by a rule, and every bare token
 *      of 16+ characters, goes to pg_ml_score(); the policy masks or flags.
 *
 * Segment ends (open_end): a value of a full-mask key that runs into the end
 * of a TCP segment is masked and reported in sc->open so the caller can keep
 * masking at the start of the next in-order segment. Card numbers, e-mail
 * local parts and coordinate pairs cut by the segment end are masked
 * conservatively, so the part already sent never holds the whole secret.
 *
 * No allocation, no static mutable state.
 * ----------------------------------------------------------------------------
 */
#include <string.h>
#include "pg_rules_int.h"
#include "pg_ml.h"
#include "pg_lat.h"

/* ------------------------------------------------------------ key rules -- */
enum {
    R_NONE = 0, R_PASSWORD, R_TOKEN, R_CARD, R_CVV, R_EMAIL, R_PHONE, R_ID,
    R_VIN, R_GPS,
    /* GPS as an integer in 1e-N degrees ("lat_e7":481371543), N = 5..9 */
    R_GPS_E5, R_GPS_E6, R_GPS_E7, R_GPS_E8, R_GPS_E9,
    /* header-only rules */
    R_AUTH, R_COOKIE, R_SETCOOKIE, R_CDISP, R_BENIGN
};

typedef struct {
    const char *name;
    uint8_t     rule;
} key_rule_t;

/* Whole (normalized) key names. */
static const key_rule_t key_table[] = {
    { "password", R_PASSWORD }, { "passwd", R_PASSWORD }, { "pwd", R_PASSWORD },
    { "pass", R_PASSWORD }, { "passphrase", R_PASSWORD }, { "pin", R_PASSWORD },
    { "passcode", R_PASSWORD }, { "pass_word", R_PASSWORD }, { "passwort", R_PASSWORD },
    { "kennwort", R_PASSWORD },
    { "iban", R_CARD }, { "account_number", R_CARD }, { "bank_account", R_CARD },
    { "token", R_TOKEN }, { "access_token", R_TOKEN }, { "refresh_token", R_TOKEN },
    { "id_token", R_TOKEN }, { "auth_token", R_TOKEN }, { "api_key", R_TOKEN },
    { "apikey", R_TOKEN }, { "secret", R_TOKEN }, { "client_secret", R_TOKEN },
    { "session", R_TOKEN }, { "sessionid", R_TOKEN }, { "session_id", R_TOKEN },
    { "sid", R_TOKEN }, { "jwt", R_TOKEN }, { "bearer", R_TOKEN },
    { "signature", R_TOKEN }, { "private_key", R_TOKEN }, { "auth", R_TOKEN },
    { "authorization", R_TOKEN }, { "access_key", R_TOKEN }, { "secret_key", R_TOKEN },
    { "credential", R_TOKEN }, { "credentials", R_TOKEN }, { "otp", R_TOKEN },
    { "card", R_CARD }, { "card_number", R_CARD }, { "cardnumber", R_CARD },
    { "cc", R_CARD }, { "cc_number", R_CARD }, { "ccnum", R_CARD }, { "pan", R_CARD },
    { "credit_card", R_CARD }, { "creditcard", R_CARD },
    { "cvv", R_CVV }, { "cvc", R_CVV }, { "cvv2", R_CVV }, { "cvc2", R_CVV }, { "csc", R_CVV },
    { "email", R_EMAIL }, { "mail", R_EMAIL }, { "e_mail", R_EMAIL },
    { "email_address", R_EMAIL },
    { "phone", R_PHONE }, { "mobile", R_PHONE }, { "tel", R_PHONE },
    { "msisdn", R_PHONE }, { "phone_number", R_PHONE }, { "telephone", R_PHONE },
    { "username", R_ID }, { "user", R_ID }, { "user_name", R_ID }, { "login", R_ID },
    { "driver_id", R_ID }, { "driver_name", R_ID }, { "name", R_ID },
    { "first_name", R_ID }, { "last_name", R_ID }, { "full_name", R_ID },
    { "firstname", R_ID }, { "lastname", R_ID }, { "fullname", R_ID },
    { "client_id", R_ID }, { "plate", R_ID }, { "license_plate", R_ID },
    { "user_id", R_ID }, { "driver", R_ID },
    { "vin", R_VIN },
    { "lat", R_GPS }, { "latitude", R_GPS }, { "lon", R_GPS }, { "lng", R_GPS },
    { "long", R_GPS }, { "longitude", R_GPS }, { "gps", R_GPS },
    { "position", R_GPS }, { "coords", R_GPS }, { "coordinates", R_GPS },
    { "loc", R_GPS }, { "geo", R_GPS }, { "geolocation", R_GPS }, { "geo_location", R_GPS },
    { "latlng", R_GPS }, { "latlon", R_GPS }, { "lat_lng", R_GPS }, { "lat_lon", R_GPS },
};

/* Key name endings ("db_password", "device_token", "contact_email"). */
static const key_rule_t suffix_table[] = {
    { "_password", R_PASSWORD }, { "_passwd", R_PASSWORD }, { "_pwd", R_PASSWORD },
    { "_passphrase", R_PASSWORD }, { "_pass", R_PASSWORD }, { "_iban", R_CARD },
    { "_token", R_TOKEN }, { "_secret", R_TOKEN }, { "_api_key", R_TOKEN },
    { "_apikey", R_TOKEN }, { "_access_key", R_TOKEN }, { "_secret_key", R_TOKEN },
    { "_private_key", R_TOKEN }, { "_session_id", R_TOKEN }, { "_sessionid", R_TOKEN },
    { "_card_number", R_CARD }, { "_email", R_EMAIL }, { "_phone", R_PHONE },
    { "_msisdn", R_PHONE }, { "_username", R_ID }, { "_user_name", R_ID },
    { "_vin", R_VIN }, { "_lat", R_GPS }, { "_lon", R_GPS }, { "_lng", R_GPS },
    { "_latitude", R_GPS }, { "_longitude", R_GPS },
};

/* Headers that never carry personal data: not given to the ML stage. */
static const char *const benign_headers[] = {
    "host", "content_type", "content_length", "accept", "user_agent", "connection",
    "date", "cache_control", "server", "transfer_encoding", "content_encoding",
    "location", "referer", "origin", "etag", "last_modified", "expires", "vary",
    "upgrade", "keep_alive", "pragma", "age", "allow", "content_language",
    "content_location", "content_range", "range", "te", "trailer", "via",
    "warning", "x_forwarded_for", "x_forwarded_proto", "x_forwarded_host",
    "x_request_id", "x_correlation_id", "traceparent", "tracestate",
    "strict_transport_security", "x_content_type_options", "x_frame_options",
    "mqtt_topic",
};
static const char *const benign_prefixes[] = { "accept_", "access_control_", "sec_", "if_" };

/* Size of a normalized key buffer (camel case may add one '_' per char). */
#define PG_NKEY_CAP (2u * PG_KEY_MAX + 1u)

static int hex_val(uint8_t c)
{
    if (pg_is_digit(c)) {
        return c - '0';
    }
    c |= 0x20;
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

/* Decode %XX (URL-encoded form key: "pass%77ord", "user%5Bpassword%5D")
 * and \u00XX (JSON escape: "password") in a key. Returns the decoded
 * length (<= key_len, at most cap). */
static uint32_t decode_key(const uint8_t *key, uint32_t key_len, uint8_t *out, uint32_t cap)
{
    uint32_t o = 0;
    for (uint32_t i = 0; i < key_len && o < cap; i++) {
        uint8_t c = key[i];
        if (c == '%' && i + 2 < key_len && hex_val(key[i + 1]) >= 0 && hex_val(key[i + 2]) >= 0) {
            c = (uint8_t)(hex_val(key[i + 1]) * 16 + hex_val(key[i + 2]));
            i += 2;
        } else if (c == '\\' && i + 5 < key_len && key[i + 1] == 'u' && key[i + 2] == '0' &&
                   key[i + 3] == '0' && hex_val(key[i + 4]) >= 0 && hex_val(key[i + 5]) >= 0) {
            c = (uint8_t)(hex_val(key[i + 4]) * 16 + hex_val(key[i + 5]));
            i += 5;
        }
        out[o++] = c;
    }
    return o;
}

/* Normalize the last component of a key (after '.', '[' or ']'):
 * lower case, '-' -> '_'; camel: also '_' before an upper-case letter that
 * follows a lower-case letter or digit ("accessToken" -> "access_token").
 * out holds PG_NKEY_CAP bytes. Returns its length, 0 if empty or too long. */
static uint32_t norm_key(const uint8_t *key, uint32_t key_len, char *out, int camel)
{
    while (key_len > 0 && key[key_len - 1] == ']') {
        key_len--;
    }
    uint32_t start = key_len;
    while (start > 0 && key[start - 1] != '.' && key[start - 1] != '[' && key[start - 1] != ']') {
        start--;
    }
    uint32_t len = key_len - start;
    if (len == 0 || len > PG_KEY_MAX) {
        return 0;
    }
    uint32_t o = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = key[start + i];
        if (c >= 'A' && c <= 'Z') {
            uint8_t prev = i > 0 ? key[start + i - 1] : 0;
            if (camel && ((prev >= 'a' && prev <= 'z') || pg_is_digit(prev))) {
                out[o++] = '_';
            }
            c = (uint8_t)(c + 32);
        } else if (c == '-') {
            c = '_';
        }
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return o;
}

static int lookup_rule(const char *nk, uint32_t len)
{
    for (size_t i = 0; i < sizeof(key_table) / sizeof(key_table[0]); i++) {
        if (strcmp(nk, key_table[i].name) == 0) {
            return key_table[i].rule;
        }
    }
    if (len > 2 && nk[0] == 'x' && nk[1] == '_') {          /* X-Api-Key       */
        for (size_t i = 0; i < sizeof(key_table) / sizeof(key_table[0]); i++) {
            if (strcmp(nk + 2, key_table[i].name) == 0) {
                return key_table[i].rule;
            }
        }
    }
    for (size_t i = 0; i < sizeof(suffix_table) / sizeof(suffix_table[0]); i++) {
        size_t sl = strlen(suffix_table[i].name);
        if (len > sl && strcmp(nk + len - sl, suffix_table[i].name) == 0) {
            return suffix_table[i].rule;
        }
    }
    /* scaled integer GPS: a GPS key + "_eN" / "_1eN" (N = 5..9), e.g.
     * "lat_e7", "lon_1e7", camel case "latitudeE7" (-> "latitude_e7") */
    for (int scale = 5; scale <= 9; scale++) {
        const char s1[4] = { '_', 'e', (char)('0' + scale), '\0' };
        const char s2[5] = { '_', '1', 'e', (char)('0' + scale), '\0' };
        const char *suffixes[2] = { s1, s2 };
        for (int k = 0; k < 2; k++) {
            size_t sl = strlen(suffixes[k]);
            if (len > sl && strcmp(nk + len - sl, suffixes[k]) == 0) {
                char stem[PG_NKEY_CAP];
                memcpy(stem, nk, len - sl);
                stem[len - sl] = '\0';
                if (lookup_rule(stem, (uint32_t)(len - sl)) == R_GPS) {
                    return R_GPS_E5 + (scale - 5);
                }
            }
        }
    }
    return R_NONE;
}

/* Rule for a key of a form pair or JSON member: escapes decoded, then the
 * plain lower-case name, then its camel-case split ("clientSecret"). */
static int classify_key(const uint8_t *key, uint32_t key_len)
{
    uint8_t dk[4u * PG_KEY_MAX];
    char nk[PG_NKEY_CAP];
    if (key_len <= sizeof(dk)) {
        key_len = decode_key(key, key_len, dk, (uint32_t)sizeof(dk));
        key = dk;
    }
    uint32_t len = norm_key(key, key_len, nk, 0);
    int rule = len ? lookup_rule(nk, len) : R_NONE;
    if (rule == R_NONE) {
        len = norm_key(key, key_len, nk, 1);
        rule = len ? lookup_rule(nk, len) : R_NONE;
    }
    return rule;
}

/* Rule for an HTTP-style header name. */
static int classify_header(const uint8_t *name, uint32_t name_len)
{
    char nk[PG_NKEY_CAP];
    uint32_t len = norm_key(name, name_len, nk, 0);
    if (len == 0) {
        return R_NONE;
    }
    if (strcmp(nk, "authorization") == 0 || strcmp(nk, "proxy_authorization") == 0) {
        return R_AUTH;
    }
    if (strcmp(nk, "cookie") == 0) {
        return R_COOKIE;
    }
    if (strcmp(nk, "set_cookie") == 0) {
        return R_SETCOOKIE;
    }
    if (strcmp(nk, "content_disposition") == 0) {
        return R_CDISP;
    }
    int rule = lookup_rule(nk, len);
    if (rule != R_NONE) {
        return rule;
    }
    for (size_t i = 0; i < sizeof(benign_headers) / sizeof(benign_headers[0]); i++) {
        if (strcmp(nk, benign_headers[i]) == 0) {
            return R_BENIGN;
        }
    }
    for (size_t i = 0; i < sizeof(benign_prefixes) / sizeof(benign_prefixes[0]); i++) {
        if (strncmp(nk, benign_prefixes[i], strlen(benign_prefixes[i])) == 0) {
            return R_BENIGN;
        }
    }
    return R_NONE;
}

/* ------------------------------------------------------ char classes -- */
static int is_key_char(uint8_t c)
{
    return pg_is_alnum(c) || c == '_' || c == '-' || c == '.' || c == '[' || c == ']';
}

/* Characters a form key may follow ("compass=" is not "pass="). */
static int is_form_boundary(uint8_t c)
{
    return c == '&' || c == '?' || c == ';' || pg_is_ws(c) || c == '"' || c == '{' ||
           c == ',' || c == '(' || c == '\'' || c == '[';
}

static int is_json_boundary(uint8_t c)
{
    return c == '{' || c == ',' || c == '[' || pg_is_ws(c);
}

static int is_form_term(uint8_t c)
{
    return c == '&' || c == ';' || c == '"' || pg_is_ws(c);
}

static int is_num_char(uint8_t c)
{
    return pg_is_digit(c) || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-';
}

static int is_vin_char(uint8_t c)
{
    return pg_is_digit(c) || (c >= 'A' && c <= 'Z' && c != 'I' && c != 'O' && c != 'Q');
}

static int is_digitish(uint8_t c)
{
    return pg_is_digit(c) || c == '*';
}

/* ------------------------------------------------------- masking core -- */
void pg_scan_init(pg_scan_t *sc, pg_rules_ctx_t *ctx, pg_result_t *res,
                  uint8_t *b, uint32_t n, uint32_t base, int bol0, int open_end)
{
    sc->ctx = ctx;
    sc->res = res;
    sc->b = b;
    sc->n = n;
    sc->base = base > n ? n : base;
    sc->bol0 = (uint8_t)(bol0 != 0);
    sc->open_end = (uint8_t)(open_end != 0);
    sc->topic = 0;
    memset(&sc->open, 0, sizeof(sc->open));
    sc->ncand = 0;
}

unsigned pg_scan_mask_byte(pg_scan_t *sc, uint32_t index, uint8_t ch)
{
    if (index >= sc->n || sc->b[index] == ch) {
        return 0;
    }
    sc->b[index] = ch;
    return index >= sc->base ? 1u : 2u;
}

void pg_scan_field_done(pg_scan_t *sc, pg_mask_type_t type, uint32_t start, unsigned flags)
{
    if (!(flags & 1u)) {
        return;                         /* nothing new masked in this segment */
    }
    for (uint32_t i = start; i < sc->base; i++) {
        if (sc->b[i] == '*' || sc->b[i] == '0') {
            return;                     /* already masked (and counted) in the tail */
        }
    }
    sc->ctx->counts->masked[type]++;
    sc->res->masked_fields++;
    if (type == PG_MASK_AI) {
        sc->res->ai_catches++;
    }
}

/* Mask every byte of [s, e), or only digits (JSON number, mask '0'). */
static unsigned mask_all(pg_scan_t *sc, uint32_t s, uint32_t e, uint8_t ch, int digits_only)
{
    unsigned flags = 0;
    for (uint32_t i = s; i < e && i < sc->n; i++) {
        if (!digits_only || pg_is_digit(sc->b[i])) {
            flags |= pg_scan_mask_byte(sc, i, ch);
        }
    }
    return flags;
}

/* GPS: keep gps_decimals decimals of every number in [s, e), mask the
 * rest of the digits; PG_GPS_MASK_ALL masks every digit. '*' counts as a
 * digit position (already masked, e.g. in the tail). */
static unsigned mask_gps(pg_scan_t *sc, uint32_t s, uint32_t e, uint8_t ch)
{
    int keep = sc->ctx->policy->gps_decimals;
    unsigned flags = 0;
    uint32_t i = s;
    while (i < e) {
        if (!is_digitish(sc->b[i])) {
            i++;
            continue;
        }
        while (i < e && is_digitish(sc->b[i])) {
            if (keep < 0 && pg_is_digit(sc->b[i])) {
                flags |= pg_scan_mask_byte(sc, i, ch);
            }
            i++;
        }
        if (i < e && sc->b[i] == '.') {
            i++;
            int decimals = 0;
            while (i < e && is_digitish(sc->b[i])) {
                if ((keep < 0 || decimals >= keep) && pg_is_digit(sc->b[i])) {
                    flags |= pg_scan_mask_byte(sc, i, ch);
                }
                decimals++;
                i++;
            }
        }
    }
    return flags;
}

/* GPS as an integer in 1e-scale degrees ("lat_e7":481371543 = 48.1371543):
 * keep the whole degrees and gps_decimals decimals, mask the other digits;
 * PG_GPS_MASK_ALL masks every digit. A number cut by the segment end
 * (unterm) is masked completely: its length, so its scale, is unknown. A
 * number with a '.' is a plain coordinate (mask_gps). */
static unsigned mask_gps_scaled(pg_scan_t *sc, uint32_t s, uint32_t e, uint8_t ch,
                                int scale, int unterm)
{
    int keep = sc->ctx->policy->gps_decimals;
    unsigned flags = 0;
    uint32_t i = s;
    while (i < e) {
        if (!is_digitish(sc->b[i])) {
            i++;
            continue;
        }
        uint32_t ds = i;
        while (i < e && is_digitish(sc->b[i])) {
            i++;
        }
        if (i < e && sc->b[i] == '.') {
            flags |= mask_gps(sc, ds, e, ch);
            return flags;
        }
        uint32_t digits = i - ds;
        uint32_t keep_n = 0;
        if (keep >= 0 && !(unterm && i >= e)) {
            uint32_t whole = digits > (uint32_t)scale ? digits - (uint32_t)scale : 0u;
            uint32_t lead_zeros = digits < (uint32_t)scale ? (uint32_t)scale - digits : 0u;
            uint32_t kept_dec = (uint32_t)keep > lead_zeros ? (uint32_t)keep - lead_zeros : 0u;
            keep_n = whole + kept_dec;
            if (keep_n > digits) {
                keep_n = digits;
            }
        }
        for (uint32_t p = ds + keep_n; p < i; p++) {
            if (pg_is_digit(sc->b[p])) {
                flags |= pg_scan_mask_byte(sc, p, ch);
            }
        }
    }
    return flags;
}

/* Apply the rule of a sensitive key to its value [vs, ve).
 * is_num: unquoted JSON number. unterm: the value runs into b[n]. */
static void apply_rule(pg_scan_t *sc, int rule, uint32_t vs, uint32_t ve, int is_num,
                       int unterm, uint8_t term, uint8_t esc)
{
    const pg_policy_t *policy = sc->ctx->policy;
    uint8_t *b = sc->b;
    uint8_t ch = is_num ? '0' : '*';
    unsigned flags = 0;
    int full = 0, may_open = 1;
    pg_mask_type_t type;

    switch (rule) {
    case R_PASSWORD: type = PG_MASK_PASSWORD; full = 1; break;
    case R_TOKEN:
    case R_AUTH:     type = PG_MASK_TOKEN;    full = 1; break;
    case R_ID:       type = PG_MASK_ID;       full = 1; break;
    case R_PHONE:    type = PG_MASK_PHONE;    full = 1; break;
    case R_CVV:      type = PG_MASK_CARD;     full = 1; break;
    case R_CARD: {
        type = PG_MASK_CARD;
        uint32_t digits = 0;
        for (uint32_t i = vs; i < ve; i++) {
            digits += pg_is_digit(b[i]) ? 1u : 0u;
        }
        if (!unterm && digits >= 13 && digits <= 19) {
            uint32_t to_mask = digits - 4;
            for (uint32_t i = vs; i < ve && to_mask > 0; i++) {
                if (pg_is_digit(b[i])) {
                    flags |= pg_scan_mask_byte(sc, i, ch);
                    to_mask--;
                }
            }
        } else {
            full = 1;
        }
        break;
    }
    case R_EMAIL: {
        type = PG_MASK_EMAIL;
        may_open = 0;                       /* the tail re-detects the domain */
        uint32_t at = ve;
        for (uint32_t i = vs; i < ve; i++) {
            if (b[i] == '@' || (b[i] == '%' && i + 2 < ve && b[i + 1] == '4' && b[i + 2] == '0')) {
                at = i;
                break;
            }
        }
        if (!unterm && at < ve) {
            flags |= mask_all(sc, vs, at, ch, is_num);
        } else {
            full = 1;
        }
        break;
    }
    case R_VIN: {
        type = PG_MASK_VIN;
        may_open = 0;
        uint32_t keep = policy->vin_mode == PG_VIN_KEEP_WMI ? 3u : 0u;
        if (ve - vs > keep) {
            flags |= mask_all(sc, vs + keep, ve, ch, is_num);
        }
        break;
    }
    case R_GPS:
        type = PG_MASK_GPS;
        may_open = 0;
        flags |= mask_gps(sc, vs, ve, ch);
        break;
    case R_GPS_E5: case R_GPS_E6: case R_GPS_E7: case R_GPS_E8: case R_GPS_E9:
        type = PG_MASK_GPS;
        may_open = 0;
        flags |= mask_gps_scaled(sc, vs, ve, ch, 5 + (rule - R_GPS_E5), unterm);
        break;
    default:
        return;
    }
    if (full) {
        flags |= mask_all(sc, vs, ve, ch, is_num);
    }
    pg_scan_field_done(sc, type, vs, flags);
    if (full && may_open && unterm && sc->open_end) {
        sc->open.active = 1;
        sc->open.term = term;
        sc->open.esc = esc;
        sc->open.ch = ch;
        sc->open.type = (uint8_t)type;
        sc->open.counted = ve > vs;
    }
}

static void add_cand(pg_scan_t *sc, uint8_t kind, uint32_t ks, uint32_t kl,
                     uint32_t vs, uint32_t ve, uint8_t term, uint8_t esc)
{
    if (sc->ncand >= PG_MAX_CAND || ve <= vs) {
        return;
    }
    if (kind == PG_CAND_VALUE) {
        for (uint32_t i = vs; i < ve; i++) {
            if (pg_is_ws(sc->b[i])) {
                kind = PG_CAND_TEXT;       /* free text: score its tokens        */
                break;
            }
        }
    }
    pg_cand_t *c = &sc->cand[sc->ncand++];
    c->ks = ks;
    c->kl = kl;
    c->vs = vs;
    c->ve = ve;
    c->kind = kind;
    c->unterm = (uint8_t)(ve >= sc->n && term != PG_TERM_NONE);
    c->term = term;
    c->esc = esc;
}

/* ------------------------------------------------------------ headers -- */
static const char *const auth_schemes[] = {
    "basic", "bearer", "digest", "token", "negotiate", "ntlm", "hoba", "mutual"
};

/* Authorization: keep a known scheme word, mask the credentials. */
static unsigned mask_auth(pg_scan_t *sc, uint32_t v, uint32_t ve)
{
    uint8_t *b = sc->b;
    uint32_t w = v;
    while (w < ve && pg_is_alpha(b[w]) && w - v <= 12) {
        w++;
    }
    uint32_t start = v;
    if (w > v && w < ve && b[w] == ' ') {
        char word[16];
        uint32_t wl = w - v;
        for (uint32_t i = 0; i < wl; i++) {
            word[i] = (char)(b[v + i] | 0x20);
        }
        word[wl] = '\0';
        for (size_t i = 0; i < sizeof(auth_schemes) / sizeof(auth_schemes[0]); i++) {
            if (strcmp(word, auth_schemes[i]) == 0) {
                start = w + 1;
                break;
            }
        }
    }
    return mask_all(sc, start, ve, '*', 0);
}

/* Cookie: mask the value of every name=value pair (Set-Cookie: the first). */
static unsigned mask_cookie(pg_scan_t *sc, uint32_t v, uint32_t ve, int first_only)
{
    uint8_t *b = sc->b;
    unsigned flags = 0;
    uint32_t i = v;
    while (i < ve) {
        while (i < ve && (b[i] == ' ' || b[i] == ';')) {
            i++;
        }
        while (i < ve && b[i] != '=' && b[i] != ';') {
            i++;
        }
        if (i < ve && b[i] == '=') {
            i++;
            while (i < ve && b[i] != ';') {
                flags |= pg_scan_mask_byte(sc, i, '*');
                i++;
            }
        }
        if (first_only) {
            break;
        }
    }
    return flags;
}

static uint32_t find_seq(const uint8_t *b, uint32_t from, uint32_t n, const char *seq)
{
    uint32_t len = (uint32_t)strlen(seq);
    for (uint32_t i = from; i + len <= n; i++) {
        if (memcmp(b + i, seq, len) == 0) {
            return i;
        }
    }
    return n;
}

/* multipart/form-data part: Content-Disposition: form-data; name="password"
 * -> mask the part body (after the blank line, up to CRLF--). */
static uint32_t multipart_part(pg_scan_t *sc, uint32_t v, uint32_t ve)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = v; i + 6 <= ve; i++) {
        if ((i == v || b[i - 1] == ' ' || b[i - 1] == ';') && memcmp(b + i, "name=", 5) == 0) {
            int quoted = b[i + 5] == '"';             /* name="password" / name=password */
            uint32_t ns = i + 5 + (quoted ? 1u : 0u), ne = ns;
            while (ne < ve && (quoted ? b[ne] != '"' : (b[ne] != ';' && !pg_is_ws(b[ne])))) {
                ne++;
            }
            int rule = classify_key(b + ns, ne - ns);
            if (rule == R_NONE) {
                return ve;
            }
            uint32_t blank = find_seq(b, ve, n, "\r\n\r\n");
            if (blank >= n) {
                return ve;
            }
            uint32_t bs = blank + 4;
            uint32_t be = find_seq(b, bs, n, "\r\n--");
            apply_rule(sc, rule, bs, be, 0, be >= n, PG_TERM_HEADER, 0);
            return be > ve ? be : ve;
        }
    }
    return ve;
}

/* "Name: value" at the beginning of a line. */
static int header_line(pg_scan_t *sc, uint32_t i, uint32_t *next)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n, k = i;
    while (k < n && k - i <= PG_KEY_MAX && (pg_is_alnum(b[k]) || b[k] == '-' || b[k] == '_')) {
        k++;
    }
    if (k == i || k >= n || b[k] != ':' || k - i > PG_KEY_MAX) {
        return 0;
    }
    if (k + 1 < n && b[k + 1] == '/') {
        return 0;                                    /* "https://..."          */
    }
    uint32_t v = k + 1;
    while (v < n && (b[v] == ' ' || b[v] == '\t')) {
        v++;
    }
    uint32_t ve = v;
    while (ve < n && b[ve] != '\r' && b[ve] != '\n') {
        ve++;
    }
    int unterm = ve >= n;
    int rule = classify_header(b + i, k - i);
    *next = v;
    switch (rule) {
    case R_AUTH:
    case R_COOKIE:
    case R_SETCOOKIE: {
        unsigned flags = rule == R_AUTH ? mask_auth(sc, v, ve)
                                        : mask_cookie(sc, v, ve, rule == R_SETCOOKIE);
        pg_scan_field_done(sc, PG_MASK_TOKEN, v, flags);
        if (unterm && sc->open_end) {
            sc->open.active = 1;
            sc->open.term = PG_TERM_HEADER;
            sc->open.esc = 0;
            sc->open.ch = '*';
            sc->open.type = PG_MASK_TOKEN;
            sc->open.counted = flags != 0;
        }
        *next = ve;
        break;
    }
    case R_CDISP:
        *next = multipart_part(sc, v, ve);
        break;
    case R_BENIGN:
        add_cand(sc, PG_CAND_SKIP, i, k - i, v, ve, PG_TERM_NONE, 0);   /* keep scanning inside */
        break;
    case R_NONE:
        add_cand(sc, PG_CAND_VALUE, i, k - i, v, ve, PG_TERM_NONE, 0);
        break;
    default:
        apply_rule(sc, rule, v, ve, 0, unterm, PG_TERM_HEADER, 0);
        *next = ve;
        break;
    }
    if (*next <= i) {
        *next = i + 1;
    }
    return 1;
}

/* --------------------------------------------------------------- JSON -- */
/* End of a JSON string whose content starts at s: index of the closing
 * quote qc (escv: of the backslash of the closing \"), or n if it runs into
 * the end; *esc = 1 if b[n-1] is a pending backslash. */
static uint32_t jstr_end(const uint8_t *b, uint32_t s, uint32_t n, int escv, uint8_t qc,
                         uint8_t *esc)
{
    *esc = 0;
    for (uint32_t i = s; i < n; i++) {
        if (b[i] == '\\') {
            if (i + 1 >= n) {
                *esc = 1;
                return n;
            }
            if (escv && b[i + 1] == qc) {
                return i;
            }
            i++;
            continue;
        }
        if (b[i] == qc) {
            return i;
        }
    }
    return n;
}

/* "key": value  (or \"key\": value inside a JSON string, or the
 * single-quoted 'key': 'value' of JS / Python literals). */
static int json_member(pg_scan_t *sc, uint32_t i, uint32_t *next)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n, ks;
    int escv = 0;
    uint8_t qc = b[i] == '\'' ? '\'' : '"';
    if (b[i] == '\\') {
        if (i + 1 >= n || b[i + 1] != '"') {
            return 0;
        }
        escv = 1;
        ks = i + 2;
    } else {
        ks = i + 1;
    }
    if (i > 0 && !is_json_boundary(b[i - 1])) {
        return 0;
    }
    uint32_t k = ks;
    while (k < n && k - ks <= PG_KEY_MAX &&
           (is_key_char(b[k]) || b[k] == '$' || b[k] == '@' ||
            (!escv && b[k] == '\\' && k + 1 < n && b[k + 1] == 'u'))) {   /* w */
        k++;
    }
    if (k == ks || k >= n || k - ks > PG_KEY_MAX) {
        return 0;
    }
    uint32_t q;
    if (escv) {
        if (b[k] != '\\' || k + 1 >= n || b[k + 1] != '"') {
            return 0;
        }
        q = k + 2;
    } else {
        if (b[k] != qc) {
            return 0;
        }
        q = k + 1;
    }
    while (q < n && pg_is_ws(b[q])) {
        q++;
    }
    if (q >= n || b[q] != ':') {
        return 0;
    }
    q++;
    while (q < n && pg_is_ws(b[q])) {
        q++;
    }
    *next = q;
    if (q >= n) {
        return 1;
    }
    int rule = classify_key(b + ks, k - ks);
    uint8_t c = b[q];
    int str = escv ? (c == '\\' && q + 1 < n && b[q + 1] == '"') : (c == qc);
    uint8_t sterm = escv ? PG_TERM_JSTR_ESC : (qc == '\'' ? PG_TERM_SQUOTE : PG_TERM_JSTR);
    if (str) {
        uint32_t vs = q + (escv ? 2u : 1u);
        uint8_t esc;
        uint32_t ve = jstr_end(b, vs, n, escv, qc, &esc);
        int unterm = ve >= n;
        if (rule != R_NONE) {
            apply_rule(sc, rule, vs, ve, 0, unterm, sterm, esc);
            *next = unterm ? n : ve + (escv ? 2u : 1u);
        } else {
            add_cand(sc, PG_CAND_VALUE, ks, k - ks, vs, ve, sterm, esc);
            *next = vs;                 /* scan inside: "q":"user=alice"      */
        }
    } else if (c == '-' || pg_is_digit(c)) {
        uint32_t ve = q;
        while (ve < n && is_num_char(b[ve])) {
            ve++;
        }
        if (rule != R_NONE) {
            apply_rule(sc, rule, q, ve, 1, ve >= n, PG_TERM_JNUM, 0);
        }
        *next = ve;
    } else if (c == '[' && rule == R_GPS) {
        /* "coords":[48.137154,11.576124] */
        uint32_t j = q + 1;
        unsigned flags = 0;
        for (;;) {
            while (j < n && (pg_is_ws(b[j]) || b[j] == ',')) {
                j++;
            }
            if (j >= n || !(b[j] == '-' || pg_is_digit(b[j]))) {
                break;
            }
            uint32_t ne = j;
            while (ne < n && is_num_char(b[ne])) {
                ne++;
            }
            flags |= mask_gps(sc, j, ne, '0');
            j = ne;
        }
        pg_scan_field_done(sc, PG_MASK_GPS, q, flags);
        *next = j > q ? j : q + 1;
    } else if (c == '[' && rule != R_NONE && !escv) {
        /* "password":["a","b"] / "pin":[1,2]: every scalar element */
        uint32_t j = q + 1;
        for (;;) {
            while (j < n && (pg_is_ws(b[j]) || b[j] == ',')) {
                j++;
            }
            if (j >= n) {
                break;
            }
            if (b[j] == qc) {
                uint8_t esc;
                uint32_t ve = jstr_end(b, j + 1, n, 0, qc, &esc);
                apply_rule(sc, rule, j + 1, ve, 0, ve >= n, sterm, esc);
                j = ve >= n ? n : ve + 1;
            } else if (b[j] == '-' || pg_is_digit(b[j])) {
                uint32_t ne = j;
                while (ne < n && is_num_char(b[ne])) {
                    ne++;
                }
                apply_rule(sc, rule, j, ne, 1, ne >= n, PG_TERM_JNUM, 0);
                j = ne;
            } else {
                break;
            }
        }
        *next = j > q ? j : q + 1;
    }
    return 1;
}

/* --------------------------------------------------------------- form -- */
/* ------------------------------------------------------- HTML attributes --
 * Inside a tag (<input id="password" name="password" value="x">) name=,
 * id=, type=, for=, autocomplete= and class= describe the markup: their
 * values are never secrets, and the key rules must not read "name=\"password\""
 * as a password field. value= / placeholder= of an element whose name or id
 * is a sensitive key (or whose type is password) hold the secret: masked by
 * that key's rule. Limitation: the element's name/id/type must be inside the
 * same segment (or the 256-byte tail) as the value= attribute. */
static int in_html_tag(const pg_scan_t *sc, uint32_t i)
{
    const uint8_t *b = sc->b;
    uint32_t lim = i > 512 ? i - 512 : 0, p = i;
    while (p > lim) {
        p--;
        if (b[p] == '>') {
            return 0;
        }
        if (b[p] == '<') {
            return p + 1 < sc->n && pg_is_alpha(b[p + 1]);
        }
    }
    return 0;
}

static int attr_is(const uint8_t *k, uint32_t kl, const char *name)
{
    uint32_t nl = (uint32_t)strlen(name);
    if (kl != nl) {
        return 0;
    }
    for (uint32_t i = 0; i < kl; i++) {
        if ((uint8_t)(k[i] | 0x20) != (uint8_t)name[i]) {
            return 0;
        }
    }
    return 1;
}

/* Value extent of the attribute whose '=' is at eq: [*vs, *ve); *quoted. */
static void attr_value(const pg_scan_t *sc, uint32_t eq, uint32_t *vs, uint32_t *ve, int *quoted)
{
    const uint8_t *b = sc->b;
    uint32_t n = sc->n, v = eq + 1;
    if (v < n && (b[v] == '"' || b[v] == '\'')) {
        uint8_t q = b[v];
        *quoted = 1;
        *vs = v + 1;
        *ve = *vs;
        while (*ve < n && b[*ve] != q) {
            (*ve)++;
        }
    } else {
        *quoted = 0;
        *vs = v;
        *ve = v;
        while (*ve < n && !pg_is_ws(b[*ve]) && b[*ve] != '>') {
            (*ve)++;
        }
    }
}

/* Rule of the element the attribute at i belongs to (R_NONE if unknown). */
static int html_tag_rule(const pg_scan_t *sc, uint32_t i)
{
    const uint8_t *b = sc->b;
    uint32_t n = sc->n, ts = i;
    while (ts > 0 && b[ts] != '<') {
        ts--;
    }
    int rule = R_NONE;
    uint32_t p = ts + 1;
    while (p < n && b[p] != '>') {
        if (!(pg_is_ws(b[p - 1]) && pg_is_alpha(b[p]))) {
            p++;
            continue;
        }
        uint32_t k = p;
        while (k < n && (pg_is_alnum(b[k]) || b[k] == '-' || b[k] == '_')) {
            k++;
        }
        uint32_t vs, ve;
        int quoted;
        if (k < n && b[k] == '=') {
            attr_value(sc, k, &vs, &ve, &quoted);
            if (attr_is(b + p, k - p, "type") && ve - vs == 8 &&
                attr_is(b + vs, 8, "password")) {
                return R_PASSWORD;
            }
            if ((attr_is(b + p, k - p, "name") || attr_is(b + p, k - p, "id")) &&
                rule == R_NONE) {
                rule = classify_key(b + vs, ve - vs);
            }
            p = ve > k ? ve : k + 1;
        } else {
            p = k > p ? k : p + 1;
        }
    }
    return rule;
}

/* Handle key=value when the pair is an attribute of an HTML tag. */
static int html_attr(pg_scan_t *sc, uint32_t i, uint32_t k, uint32_t *next)
{
    uint8_t *b = sc->b;
    static const char *const structural[] = {
        "name", "id", "type", "for", "autocomplete", "class"
    };
    uint32_t kl = k - i, vs, ve;
    int quoted;
    if (!in_html_tag(sc, i)) {
        return 0;
    }
    for (size_t a = 0; a < sizeof(structural) / sizeof(structural[0]); a++) {
        if (attr_is(b + i, kl, structural[a])) {
            attr_value(sc, k, &vs, &ve, &quoted);
            *next = ve > i ? ve : i + 1;
            return 1;
        }
    }
    int is_value = attr_is(b + i, kl, "value");
    int is_ph = attr_is(b + i, kl, "placeholder");
    if (!is_value && !is_ph) {
        return 0;
    }
    int rule = html_tag_rule(sc, i);
    if (rule == R_NONE || (is_ph && rule != R_PASSWORD && rule != R_TOKEN)) {
        return 0;                               /* default handling (ML)    */
    }
    attr_value(sc, k, &vs, &ve, &quoted);
    apply_rule(sc, rule, vs, ve, 0, ve >= sc->n, quoted ? PG_TERM_QUOTE : PG_TERM_FORM, 0);
    *next = ve > i ? ve : i + 1;
    return 1;
}

/* key=value (query string, form body, cookie pair, free text). */
static int form_pair(pg_scan_t *sc, uint32_t i, uint32_t *next)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    if (i > 0 && !is_form_boundary(b[i - 1])) {
        return 0;
    }
    uint32_t k = i;
    while (k < n && k - i <= PG_KEY_MAX && (is_key_char(b[k]) || b[k] == '%')) {
        k++;                                        /* '%': "pass%77ord="  */
    }
    if (k >= n || b[k] != '=' || k - i > PG_KEY_MAX) {
        return 0;
    }
    if (html_attr(sc, i, k, next)) {
        return 1;
    }
    int rule = classify_key(b + i, k - i);
    uint32_t v = k + 1, vs, ve;
    uint8_t term;
    if (v < n && b[v] == '"') {
        vs = v + 1;
        ve = vs;
        while (ve < n && b[ve] != '"') {
            ve++;
        }
        term = PG_TERM_QUOTE;
    } else {
        vs = v;
        ve = v;
        while (ve < n && !is_form_term(b[ve])) {
            ve++;
        }
        if (rule == R_CARD || rule == R_PHONE) {
            /* "card=4111 1111 1111 1111": digit groups with single spaces */
            while (ve + 1 < n && (b[ve] == ' ' || b[ve] == '-') && pg_is_digit(b[ve + 1])) {
                ve++;
                while (ve < n && !is_form_term(b[ve])) {
                    ve++;
                }
            }
        }
        term = PG_TERM_FORM;
    }
    if (rule != R_NONE) {
        apply_rule(sc, rule, vs, ve, 0, ve >= n, term, 0);
        *next = ve > i ? ve : i + 1;
    } else {
        add_cand(sc, PG_CAND_VALUE, i, k - i, vs, ve, term, 0);
        *next = vs;
    }
    return 1;
}

static void pass_keys(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t i = 0;
    while (i < sc->n) {
        uint8_t c = b[i];
        uint32_t next = 0;
        int bol = i == 0 ? sc->bol0 : b[i - 1] == '\n';
        if (bol && (c == ' ' || c == '\t')) {
            /* indented "key: value" (YAML config, folded header line) */
            uint32_t s = i;
            while (s < sc->n && (b[s] == ' ' || b[s] == '\t')) {
                s++;
            }
            if (s < sc->n && pg_is_alpha(b[s]) && header_line(sc, s, &next)) {
                i = next > s ? next : s + 1;
                continue;
            }
        }
        if ((bol && pg_is_alpha(c) && header_line(sc, i, &next)) ||
            ((c == '"' || c == '\\' || c == '\'') && json_member(sc, i, &next)) ||
            ((pg_is_alpha(c) || c == '_') && form_pair(sc, i, &next))) {
            i = next > i ? next : i + 1;
            continue;
        }
        i++;
    }
}

/* ---------------------------------------------------- free-text rules -- */
static int is_email_local(uint8_t c)
{
    return pg_is_alnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
}

/* user@example.com / user%40example.com: mask the local part. */
static void detect_email(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 1; i < n; i++) {
        uint32_t at_len;
        if (b[i] == '@') {
            at_len = 1;
        } else if (b[i] == '%' && i + 2 < n && b[i + 1] == '4' && b[i + 2] == '0') {
            at_len = 3;
        } else if (sc->open_end && b[i] == '%' &&
                   (i + 1 == n || (i + 2 == n && b[i + 1] == '4'))) {
            at_len = 0;                         /* "%40" cut by the segment end */
        } else {
            continue;
        }
        uint32_t ls = i;
        while (ls > 0 && is_email_local(b[ls - 1]) && !(at_len != 1 && b[ls - 1] == '+')) {
            ls--;
        }
        if (ls == i || (at_len == 0 && ls > 0 && (b[ls - 1] == '&' || b[ls - 1] == '?'))) {
            continue;       /* "&pass%" cut: a URL-encoded key ("pass%77ord="), */
        }                   /* not an e-mail; masking it would hide the key     */
        int ok = 0;
        if (at_len == 0) {
            for (uint32_t p = ls; p < i; p++) {
                ok |= pg_is_alpha(b[p]);
            }
        } else {
            uint32_t ds = i + at_len, de = ds;
            while (de < n && (pg_is_alnum(b[de]) || b[de] == '.' || b[de] == '-')) {
                de++;
            }
            uint32_t raw_end = de;
            while (de > ds && (b[de - 1] == '.' || b[de - 1] == '-')) {
                de--;
            }
            uint32_t tld = 0;
            while (tld < de - ds && pg_is_alpha(b[de - 1 - tld])) {
                tld++;
            }
            ok = tld >= 2 && de - tld - 1 > ds && b[de - tld - 1] == '.';
            if (!ok && sc->open_end && raw_end >= n) {
                ok = 1;                          /* domain cut by the segment end */
            }
        }
        if (ok) {
            unsigned flags = mask_all(sc, ls, i, '*', 0);
            if (flags == 2u && at_len != 0) {
                /* The whole local part was already sent unmasked with the
                 * previous segment (cut exactly before '@'): break the
                 * address by masking the domain name in this segment. */
                for (uint32_t p = i + at_len; p < n && (pg_is_alnum(b[p]) || b[p] == '-'); p++) {
                    flags |= pg_scan_mask_byte(sc, p, '*');
                }
            }
            pg_scan_field_done(sc, PG_MASK_EMAIL, ls, flags);
        }
    }
}

static int is_phone_sep(uint8_t c)
{
    return c == ' ' || c == '-' || c == '.' || c == '(' || c == ')';
}

/* +49 170 1234567 / %2B491701234567: 10-15 digits after a '+'. */
static void detect_phone(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t plen;
        if (b[i] == '+') {
            if (i > 0 && pg_is_alnum(b[i - 1])) {
                continue;
            }
            plen = 1;
        } else if (b[i] == '%' && i + 2 < n && b[i + 1] == '2' && (b[i + 2] | 0x20) == 'b') {
            plen = 3;
        } else {
            continue;
        }
        uint32_t j = i + plen;
        if (j >= n || !pg_is_digit(b[j])) {
            continue;
        }
        uint32_t digits = 0, end = j, seps = 0;
        while (j < n) {
            if (pg_is_digit(b[j])) {
                digits++;
                j++;
                end = j;
                seps = 0;
            } else if (is_phone_sep(b[j]) && seps < 2) {
                seps++;
                j++;
            } else {
                break;
            }
        }
        if (digits >= 10 && digits <= 15 && (end >= n || !pg_is_alnum(b[end]))) {
            unsigned flags = mask_all(sc, i + plen, end, '*', 1);
            pg_scan_field_done(sc, PG_MASK_PHONE, i, flags);
        } else if (sc->open_end && j >= n && digits < 10) {
            /* "+4915" cut by the segment end: it may be a phone number whose
             * rest follows (fail closed: the digits already here are masked) */
            unsigned flags = mask_all(sc, i + plen, end, '*', 1);
            pg_scan_field_done(sc, PG_MASK_PHONE, i, flags);
        }
        if (sc->open_end && j >= n && digits < 15 &&
            !sc->open.active) {
            sc->open.active = 1;               /* masks the digits that follow */
            sc->open.term = PG_TERM_PHONE;
            sc->open.esc = (uint8_t)digits;
            sc->open.ch = '*';
            sc->open.type = PG_MASK_PHONE;
            sc->open.counted = 1;
        }
        i = end - 1;
    }
}

static int luhn_digits(const uint8_t *digits, uint32_t count)
{
    uint32_t sum = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t d = digits[count - 1 - i];
        if (i & 1u) {
            d *= 2;
            if (d > 9) {
                d -= 9;
            }
        }
        sum += d;
    }
    return count > 1 && sum % 10 == 0;
}

int pg_luhn_ok(const uint8_t *text, uint32_t len)
{
    uint8_t digits[64];
    uint32_t count = 0;
    if (text == NULL) {
        return 0;
    }
    for (uint32_t i = 0; i < len; i++) {
        if (pg_is_digit(text[i])) {
            if (count >= sizeof(digits)) {
                return 0;
            }
            digits[count++] = (uint8_t)(text[i] - '0');
        } else if (text[i] != ' ' && text[i] != '-') {
            return 0;
        }
    }
    return luhn_digits(digits, count);
}

static int is_card_sep(uint8_t c)
{
    return c == ' ' || c == '-' || c == '+';
}

/* Previous non-blank byte is ':' or '[' -> digits sit in a JSON number. */
static uint8_t number_mask_char(const pg_scan_t *sc, uint32_t start)
{
    uint32_t p = start;
    while (p > 0 && (sc->b[p - 1] == ' ' || sc->b[p - 1] == '\t')) {
        p--;
    }
    return (p > 0 && (sc->b[p - 1] == ':' || sc->b[p - 1] == '[')) ? '0' : '*';
}

/* Card numbers: 13-19 digits (single ' ', '-', '+' between), issuer digit
 * 2-6, Luhn-valid, word-bounded. Keep the last 4 digits. */
static void detect_card(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n, i = 0;
    while (i < n) {
        if (!pg_is_digit(b[i]) ||
            (i > 0 && (pg_is_alnum(b[i - 1]) || b[i - 1] == '.' || b[i - 1] == '*'))) {
            i++;
            continue;
        }
        uint8_t digits[19];
        uint32_t j = i, count = 0, seps = 0;
        while (j < n) {
            if (pg_is_digit(b[j])) {
                if (count < 19) {
                    digits[count] = (uint8_t)(b[j] - '0');
                }
                count++;
                j++;
            } else if (is_card_sep(b[j]) && j + 1 < n && pg_is_digit(b[j + 1])) {
                seps++;
                j++;
            } else {
                break;
            }
        }
        uint32_t end = j;
        int at_end = end >= n || (end + 1 == n && is_card_sep(b[end]));
        int bounded = end >= n ||
                      !(pg_is_alnum(b[end]) || b[end] == '*' ||
                        (b[end] == '.' && end + 1 < n && pg_is_digit(b[end + 1])));
        int issuer = b[i] >= '2' && b[i] <= '6';
        uint32_t keep = 0;
        int hit = 0;
        if (count >= 13 && count <= 19 && bounded && issuer && luhn_digits(digits, count)) {
            hit = 1;
            keep = 4;
        } else if (sc->open_end && at_end && count >= 9 && count <= 19 && issuer) {
            hit = 1;                        /* may be a card cut by the segment end */
        }
        if (hit) {
            uint8_t ch = (seps == 0 && (end >= n || b[end] != '"')) ? number_mask_char(sc, i) : '*';
            uint32_t to_mask = count - keep;
            unsigned flags = 0;
            for (uint32_t p = i; p < end && to_mask > 0; p++) {
                if (pg_is_digit(b[p])) {
                    flags |= pg_scan_mask_byte(sc, p, ch);
                    to_mask--;
                }
            }
            pg_scan_field_done(sc, PG_MASK_CARD, i, flags);
        }
        i = end > i ? end : i + 1;
    }
}

/* Maker code (first 3 chars): any upper-case letter or digit, so invented
 * codes such as "ZQX" are accepted; the other 14 chars use the VIN set. */
static int is_wmi_char(uint8_t c)
{
    return pg_is_digit(c) || (c >= 'A' && c <= 'Z');
}

/* VIN: 17 chars ([A-Z0-9]{3} maker code + 14 of [A-HJ-NPR-Z0-9]),
 * word-bounded, >= 2 letters and >= 2 digits in free text.
 * MQTT topic scans (sc->topic) are stricter about secrecy: a topic level of
 * the VIN shape is a VIN whatever its letter/digit mix (1-digit VINs exist),
 * '*' (already masked by the previous segment) counts as a VIN char, and a
 * run of VIN characters cut by the segment end (open_end) is masked beyond
 * the kept maker code, so the part sent first never holds the VIN start. */
/* Topic scans also accept a lower-case VIN ("fleet/1hgcm82633a004352/gps"),
 * but then, as in free text, with >= 2 letters and >= 2 digits. */
static uint8_t vin_up(int topic, uint8_t c)
{
    return (topic && c >= 'a' && c <= 'z') ? (uint8_t)(c - 32) : c;
}

static void detect_vin(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n, i = 0;
    int topic = sc->topic;
    uint32_t keep = sc->ctx->policy->vin_mode == PG_VIN_KEEP_WMI ? 3u : 0u;
    while (i < n && (i + 17 <= n || (topic && sc->open_end))) {
        if (!(is_wmi_char(vin_up(topic, b[i])) || (topic && b[i] == '*')) ||
            (i > 0 && pg_is_alnum(b[i - 1]))) {
            i++;
            continue;
        }
        uint32_t j = i;
        int lower = 0;
        while (j < n && j - i < 18 &&
               ((j - i < 3 ? is_wmi_char(vin_up(topic, b[j])) : is_vin_char(vin_up(topic, b[j]))) ||
                (topic && b[j] == '*'))) {
            lower |= b[j] >= 'a' && b[j] <= 'z';
            j++;
        }
        uint32_t letters = 0, digits = 0;
        for (uint32_t p = i; p < j; p++) {
            if (pg_is_digit(b[p])) {
                digits++;
            } else {
                letters++;
            }
        }
        if (j - i == 17 && (j >= n || !pg_is_alnum(b[j]))) {
            if ((topic && !lower) || (letters >= 2 && digits >= 2)) {
                unsigned flags = mask_all(sc, i + keep, j, '*', 0);
                pg_scan_field_done(sc, PG_MASK_VIN, i, flags);
            }
        } else if (topic && sc->open_end && j >= n && j - i < 17 && j - i > keep &&
                   (!lower || digits >= 1)) {
            unsigned flags = mask_all(sc, i + keep, j, '*', 0);
            pg_scan_field_done(sc, PG_MASK_VIN, i, flags);
        }
        i = j > i ? j : i + 1;
    }
}

/* One coordinate: -?D{1,3}.D+  (D = digit or '*').
 * Returns 0 no match, 1 complete, 2 cut by b[n]. */
static int parse_coord(const uint8_t *b, uint32_t i, uint32_t n, uint32_t *end,
                       uint32_t *decimals, uint32_t *value, int *starred)
{
    uint32_t j = i;
    *decimals = 0;
    *value = 0;
    *starred = 0;
    if (j < n && b[j] == '-') {
        j++;
    }
    uint32_t s = j;
    while (j < n && is_digitish(b[j]) && j - s < 4) {
        if (b[j] == '*') {
            *starred = 1;
        } else {
            *value = *value * 10 + (uint32_t)(b[j] - '0');
        }
        j++;
    }
    *end = j;
    if (j >= n) {
        return 2;
    }
    if (j == s || j - s > 3 || b[j] != '.') {
        return 0;
    }
    j++;
    uint32_t ds = j;
    while (j < n && is_digitish(b[j])) {
        *starred |= b[j] == '*';
        j++;
    }
    *decimals = j - ds;
    *end = j;
    return j >= n ? 2 : 1;
}

/* "48.137154,11.576124" pairs anywhere in text (>= 4 decimals each). */
static void detect_gps_pair(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = b[i];
        if (!(is_digitish(c) || c == '-')) {
            continue;
        }
        if (i > 0 && (pg_is_alnum(b[i - 1]) || b[i - 1] == '.' || b[i - 1] == '*' ||
                      b[i - 1] == '-')) {
            continue;
        }
        uint32_t e1, d1, v1, e2, d2, v2;
        int s1, s2;
        int st1 = parse_coord(b, i, n, &e1, &d1, &v1, &s1);
        if (st1 == 0 || d1 < 4 || (!s1 && v1 > 90)) {
            continue;
        }
        uint32_t j = e1;
        if (j < n && b[j] == ' ') {
            j++;
        }
        if (st1 == 2 || j >= n) {
            /* "48.137154" cut by the segment end: may be half of a pair */
            if (sc->open_end) {
                unsigned flags = mask_gps(sc, i, e1, number_mask_char(sc, i));
                pg_scan_field_done(sc, PG_MASK_GPS, i, flags);
            }
            break;
        }
        if (b[j] != ',') {
            continue;
        }
        j++;
        if (j < n && b[j] == ' ') {
            j++;
        }
        int hit = 0;
        uint32_t end = j;
        if (j >= n) {
            hit = sc->open_end;
        } else {
            int st = parse_coord(b, j, n, &e2, &d2, &v2, &s2);
            end = e2;
            if (st == 1 && d2 >= 4 && (s2 || v2 <= 180) &&
                (e2 >= n || !(pg_is_alnum(b[e2]) || b[e2] == '.' || b[e2] == '*'))) {
                hit = 1;
            } else if (st == 2 && sc->open_end && (s2 || v2 <= 180)) {
                hit = 1;
            }
        }
        if (hit) {
            uint8_t ch = number_mask_char(sc, i);
            unsigned flags = mask_gps(sc, i, end, ch);
            pg_scan_field_done(sc, PG_MASK_GPS, i, flags);
            i = end > i ? end - 1 : i;
        }
    }
}

/* Mark the value cut by the segment end as open (if nothing else is);
 * flags: what this scan masked of it (counted if it changed a byte here). */
static void open_set(pg_scan_t *sc, uint8_t term, pg_mask_type_t type, unsigned flags)
{
    if (sc->open_end && !sc->open.active) {
        sc->open.active = 1;
        sc->open.term = term;
        sc->open.esc = 0;
        sc->open.ch = '*';
        sc->open.type = (uint8_t)type;
        sc->open.counted = flags != 0;
    }
}

/* scheme://user:password@host (HTTP, MQTT, database URLs): mask the
 * password. An authority cut by the segment end (open_end) after a ':' is
 * masked after the ':' (fail closed: it may be a port number, then the
 * digits of the port already in this segment are masked too). */
static int is_authority_char(uint8_t c)
{
    return c > 0x20 && c < 0x7F && c != '/' && c != '?' && c != '#' && c != '"' &&
           c != '\'' && c != '<' && c != '>' && c != '\\' && c != '@';
}

static void detect_userinfo(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 1; i + 3 <= n; i++) {
        if (b[i] != ':' || b[i + 1] != '/' || b[i + 2] != '/' || !pg_is_alnum(b[i - 1])) {
            continue;
        }
        uint32_t p = i + 3, colon = 0;
        while (p < n && is_authority_char(b[p])) {
            if (b[p] == ':' && colon == 0) {
                colon = p;
            }
            p++;
        }
        if (colon != 0 && p > colon + 1 &&
            ((p < n && b[p] == '@') || (p >= n && sc->open_end))) {
            unsigned flags = mask_all(sc, colon + 1, p, '*', 0);
            pg_scan_field_done(sc, PG_MASK_PASSWORD, colon + 1, flags);
        }
        i = p > i ? p - 1 : i;
    }
}

/* Well-known secret formats under any key or in free text: AWS access key
 * ids, GitHub / GitLab / Slack / Stripe / Google API tokens, JWTs. The
 * vendor prefix is kept (not for JWTs), the rest of the token is masked. */
typedef struct {
    const char *prefix;
    uint8_t     min_run;        /* token chars needed after the prefix       */
    uint8_t     upper_only;     /* run of A-Z / 0-9 only (AWS key ids)       */
    uint8_t     keep;           /* the prefix stays readable                 */
} tok_prefix_t;

static const tok_prefix_t token_prefixes[] = {
    { "AKIA", 16, 1, 1 }, { "ASIA", 16, 1, 1 }, { "ghp_", 30, 0, 1 }, { "gho_", 30, 0, 1 },
    { "ghu_", 30, 0, 1 }, { "ghs_", 30, 0, 1 }, { "ghr_", 30, 0, 1 },
    { "github_pat_", 30, 0, 1 }, { "glpat-", 20, 0, 1 }, { "xoxb-", 10, 0, 1 },
    { "xoxp-", 10, 0, 1 }, { "xoxa-", 10, 0, 1 }, { "xoxr-", 10, 0, 1 },
    { "sk_live_", 16, 0, 1 }, { "rk_live_", 16, 0, 1 }, { "sk_test_", 16, 0, 1 },
    { "AIza", 30, 0, 1 }, { "eyJ", 20, 0, 0 },
};

static int is_secret_token_char(uint8_t c, int upper_only)
{
    if (upper_only) {
        return pg_is_digit(c) || (c >= 'A' && c <= 'Z');
    }
    return pg_is_alnum(c) || c == '_' || c == '-' || c == '.';
}

static void detect_known_token(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 0; i < n; i++) {
        if (i > 0 && (pg_is_alnum(b[i - 1]) || b[i - 1] == '_' || b[i - 1] == '-')) {
            continue;
        }
        for (size_t t = 0; t < sizeof(token_prefixes) / sizeof(token_prefixes[0]); t++) {
            const tok_prefix_t *tp = &token_prefixes[t];
            uint32_t pl = (uint32_t)strlen(tp->prefix);
            if (i + pl > n || memcmp(b + i, tp->prefix, pl) != 0) {
                continue;
            }
            uint32_t r = i + pl;
            while (r < n && (is_secret_token_char(b[r], tp->upper_only) || b[r] == '*')) {
                r++;
            }
            int cut = r >= n && sc->open_end;
            if (r - (i + pl) >= tp->min_run || (cut && r > i + pl)) {
                unsigned flags = mask_all(sc, tp->keep ? i + pl : i, r, '*', 0);
                pg_scan_field_done(sc, PG_MASK_TOKEN, i, flags);
                if (cut) {
                    open_set(sc, PG_TERM_FORM, PG_MASK_TOKEN, flags);
                }
                i = r - 1;
            }
            break;
        }
    }
}

/* PEM private key block: mask the base64 body (line breaks kept) up to
 * "-----END"; a body cut by the segment end stays open (PG_TERM_PEM). */
static void detect_pem(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n, i = 0;
    while ((i = find_seq(b, i, n, "-----BEGIN ")) < n) {
        uint32_t le = i + 11;
        while (le < n && b[le] != '\n' && b[le] != '\r') {
            le++;
        }
        uint32_t pk = find_seq(b, i, le, "PRIVATE KEY-----");
        if (pk >= le) {
            i = le;
            continue;
        }
        uint32_t be = find_seq(b, le, n, "-----END");
        unsigned flags = 0;
        for (uint32_t p = le; p < be; p++) {
            if (!pg_is_ws(b[p])) {
                flags |= pg_scan_mask_byte(sc, p, '*');
            }
        }
        pg_scan_field_done(sc, PG_MASK_TOKEN, le, flags);
        if (be >= n) {
            open_set(sc, PG_TERM_PEM, PG_MASK_TOKEN, flags);
        }
        i = be;
    }
}

/* IBAN: 2 letters, 2 check digits, 11-30 A-Z / digits (single spaces
 * between groups allowed), ISO 7064 mod-97 == 1, word-bounded. The country
 * code and check digits are kept, the rest is masked. A run of >= 5 IBAN
 * characters cut by the segment end is masked the same way and kept open. */
static int is_iban_char(uint8_t c)
{
    return pg_is_digit(c) || (c >= 'A' && c <= 'Z');
}

static int iban_ok(const uint8_t *v, uint32_t cnt)
{
    uint32_t r = 0;
    for (uint32_t k = 0; k < cnt; k++) {
        uint8_t c = v[(k + 4) % cnt];
        r = pg_is_digit(c) ? (r * 10u + (uint32_t)(c - '0')) % 97u
                           : (r * 100u + (uint32_t)(c - 'A' + 10)) % 97u;
    }
    return r == 1;
}

static void detect_iban(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 0; i + 4 <= n; i++) {
        if (!(b[i] >= 'A' && b[i] <= 'Z' && b[i + 1] >= 'A' && b[i + 1] <= 'Z' &&
              pg_is_digit(b[i + 2]) && pg_is_digit(b[i + 3])) ||
            (i > 0 && pg_is_alnum(b[i - 1]))) {
            continue;
        }
        uint8_t v[34];
        uint32_t j = i, cnt = 0, best_end = 0;
        while (j < n && cnt < 34) {
            if (is_iban_char(b[j])) {
                v[cnt++] = b[j++];
                if (cnt >= 15 && (j >= n || !pg_is_alnum(b[j])) && iban_ok(v, cnt)) {
                    best_end = j;
                }
            } else if (b[j] == ' ' && cnt >= 4 &&
                       (j + 1 == n || is_iban_char(b[j + 1]))) {
                j++;                       /* group separator (or cut after it) */
            } else {
                break;
            }
        }
        int cut = j >= n && sc->open_end && cnt >= 5;
        uint32_t end = best_end ? best_end : (cut ? n : 0);
        if (end == 0) {
            continue;
        }
        unsigned flags = 0;
        for (uint32_t p = i + 4; p < end; p++) {
            if (is_iban_char(b[p])) {
                flags |= pg_scan_mask_byte(sc, p, '*');
            }
        }
        pg_scan_field_done(sc, PG_MASK_CARD, i, flags);
        if (cut) {
            open_set(sc, PG_TERM_IBAN, PG_MASK_CARD, flags);
        }
        i = end - 1;
    }
}

/* NMEA 0183 position sentences ($GPGGA, $GNRMC, $GPGLL, $GPGNS): the
 * latitude / longitude fields (ddmm.mmmm followed by N/S/E/W) keep whole
 * minutes (lenient: 1 decimal of minutes) and their other digits become
 * '0'; strict: every digit. A field cut by the segment end is treated so. */
static void detect_nmea(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    int keep = sc->ctx->policy->gps_decimals;
    int keep_dec = keep < 0 ? -1 : (keep >= 3 ? 1 : 0);
    for (uint32_t i = 0; i + 7 <= n; i++) {
        if (b[i] != '$' || b[i + 6] != ',' ||
            !(memcmp(b + i + 3, "GGA", 3) == 0 || memcmp(b + i + 3, "RMC", 3) == 0 ||
              memcmp(b + i + 3, "GLL", 3) == 0 || memcmp(b + i + 3, "GNS", 3) == 0)) {
            continue;
        }
        uint32_t fs = i + 7;
        while (fs <= n) {
            uint32_t fe = fs;
            while (fe < n && b[fe] != ',' && b[fe] != '*' && b[fe] != '\r' && b[fe] != '\n') {
                fe++;
            }
            int hemi = fe + 2 < n && b[fe] == ',' &&
                       (b[fe + 1] == 'N' || b[fe + 1] == 'S' || b[fe + 1] == 'E' || b[fe + 1] == 'W') &&
                       (b[fe + 2] == ',' || b[fe + 2] == '*');
            int cut = fe + 2 >= n && sc->open_end;
            if ((hemi || cut) && fe > fs) {
                unsigned flags = 0;
                int dec = -1;
                for (uint32_t p = fs; p < fe; p++) {
                    if (b[p] == '.') {
                        dec = 0;
                    } else if (pg_is_digit(b[p])) {
                        if (keep_dec < 0 || (dec >= 0 && dec++ >= keep_dec)) {
                            flags |= pg_scan_mask_byte(sc, p, '0');
                        }
                    }
                }
                pg_scan_field_done(sc, PG_MASK_GPS, fs, flags);
            }
            if (fe >= n || b[fe] != ',') {
                break;
            }
            fs = fe + 1;
        }
        i += 6;
    }
}

void pg_scan_freetext(pg_scan_t *sc)
{
    detect_userinfo(sc);
    detect_known_token(sc);
    detect_pem(sc);
    detect_iban(sc);
    detect_nmea(sc);
    detect_email(sc);
    detect_phone(sc);
    detect_card(sc);
    detect_vin(sc);
    detect_gps_pair(sc);
}

void pg_scan_names(pg_scan_t *sc)
{
    detect_vin(sc);
}

/* ----------------------------------------------------------- ML stage -- */
/* Returns 1 if the value was masked. */
static int ml_decide(pg_scan_t *sc, const uint8_t *key, uint32_t key_len,
                     uint32_t vs, uint32_t ve)
{
    pg_rules_ctx_t *ctx = sc->ctx;
    uint32_t value_len = ve - vs;
    if (!pg_ml_should_score(sc->b + vs, value_len)) {
        return 0;
    }
    uint64_t t0 = pg_now_ns();
    double score = pg_ml_score(key, key_len, sc->b + vs, value_len);
    uint64_t t1 = pg_now_ns();
    if (ctx->ml_hist != NULL) {
        pg_lat_add(ctx->ml_hist, t1 - t0);
    }
    ctx->counts->ml_scored++;
    if (!(score >= ctx->policy->ml_threshold)) {
        return 0;
    }
    int masked = 0;
    if (ctx->policy->ml_mode == PG_ML_MASK) {
        unsigned flags = mask_all(sc, vs, ve, '*', 0);
        pg_scan_field_done(sc, PG_MASK_AI, vs, flags);
        masked = 1;
    } else {
        ctx->counts->ai_flagged++;
    }
    if (ctx->on_ai != NULL) {
        ctx->on_ai(ctx->on_ai_user, key, key_len, value_len, score, masked);
    }
    return masked;
}

/* ---- fail-closed handling of a value cut by the segment end ------------
 * The head of an unknown-key value that is already in this segment is all
 * the model sees: it may be a secret whose rest arrives in the next segment.
 * Under an ML-masking policy such a head is masked (and kept open, so the
 * continuation masks the rest) when it scores at or above the threshold or
 * when it is too short to be scored at all. Harmless keys (timestamps,
 * ids of requests, units, ...) and heads shaped like an ISO time or a UUID
 * are exempt so that normal telemetry cut by a segment end stays readable.
 * Known over-masking: a value under a key not in the lists below whose first
 * 7 bytes are all that fits in the segment is masked as a whole, with its
 * continuation up to the closing quote.                                    */
static const char *const harmless_keys[] = {
    "ts", "time", "timestamp", "date", "datetime", "request_id", "compass",
    "fault_codes", "fault_code", "dtc", "bypass_valve", "passenger_count",
    "firmware", "fw", "version", "model", "status", "state", "mode", "unit",
    "units", "type", "event", "level", "rpm", "frame_counter", "lang", "locale",
    "heading", "gear", "odometer", "speed",
};
static const char *const harmless_suffixes[] = {
    "_kph", "_km", "_c", "_pct", "_rpm", "_ms", "_ts", "_time", "_at", "_date",
    "_version", "_status", "_count", "_mode", "_state",
};

static int nk_harmless(const char *nk, uint32_t len)
{
    for (size_t i = 0; i < sizeof(harmless_keys) / sizeof(harmless_keys[0]); i++) {
        if (strcmp(nk, harmless_keys[i]) == 0) {
            return 1;
        }
    }
    if (strncmp(nk, "speed_", 6) == 0 || strncmp(nk, "odometer_", 9) == 0) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(harmless_suffixes) / sizeof(harmless_suffixes[0]); i++) {
        size_t sl = strlen(harmless_suffixes[i]);
        if (len > sl && strcmp(nk + len - sl, harmless_suffixes[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Plain lower-case name, then its camel-case split ("recordedAt"). */
static int key_harmless(const uint8_t *key, uint32_t key_len)
{
    char nk[PG_NKEY_CAP];
    uint32_t len = norm_key(key, key_len, nk, 0);
    if (len == 0) {
        return 0;
    }
    if (nk_harmless(nk, len)) {
        return 1;
    }
    len = norm_key(key, key_len, nk, 1);
    return nk_harmless(nk, len);
}

/* Head of an ISO-8601 time or of a UUID. */
static int head_harmless(const uint8_t *v, uint32_t len)
{
    uint32_t i;
    if (len >= 4 && pg_is_digit(v[0]) && pg_is_digit(v[1]) && pg_is_digit(v[2]) &&
        pg_is_digit(v[3])) {
        for (i = 4; i < len; i++) {
            if (!(pg_is_digit(v[i]) || v[i] == '-' || v[i] == ':' || v[i] == '.' ||
                  v[i] == 'T' || v[i] == 'Z' || v[i] == '+')) {
                break;
            }
        }
        if (i == len && (len == 4 || v[4] == '-')) {
            return 1;
        }
    }
    for (i = 0; i < len; i++) {
        int dash = i == 8 || i == 13 || i == 18 || i == 23;
        uint8_t c = v[i] | 0x20;
        if (dash ? v[i] != '-' : !(pg_is_digit(v[i]) || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return len >= 9 && len <= 36;     /* needs the first dash: bare hex is a secret */
}

/* Rule backstop for the model: a long, whitespace-free value of the base64 /
 * base64url / hex alphabets that mixes digits and letters (and, unless it is
 * hex, upper and lower case) is an opaque token whatever the model says.
 * Applied to unknown-key values under ML-masking policies. Not a UUID. Known
 * over-masking: very long CamelCase identifiers with a digit. */
/* A value starting with '/' is a path ("/api/v1/vehicles") only if it has
 * no '+' or '=' and no segment of 24+ characters. Base64 can start with '/'
 * too ("/9j/4AAQ..." JPEG, "/6/8NQcmsobb0dxL8VF2vk9s+xIY6KV1gzSJ"): before,
 * every '/' value was taken for a path, and that token (ML score 0.268,
 * strict threshold 0.30) was stored in the clear on the Pi. */
static int looks_like_path(const uint8_t *v, uint32_t len)
{
    uint32_t seg = 0;
    for (uint32_t i = 0; i < len; i++) {
        if (v[i] == '+' || v[i] == '=') {
            return 0;
        }
        seg = v[i] == '/' ? 0 : seg + 1;
        if (seg >= 24) {
            return 0;
        }
    }
    return 1;
}

static int tokenish(const uint8_t *v, uint32_t len)
{
    if (len < 24 || (v[0] == '/' && looks_like_path(v, len)) || head_harmless(v, len)) {
        return 0;
    }
    int digit = 0, upper = 0, lower = 0, hexlow = 1, hexup = 1;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = v[i];
        if (pg_is_digit(c)) {
            digit = 1;
            continue;
        }
        if (c == '+' || c == '/' || c == '=' || c == '_' || c == '-') {
            hexlow = hexup = 0;
            continue;
        }
        if (c >= 'a' && c <= 'z') {
            lower = 1;
            hexup = 0;
            hexlow &= c <= 'f';
        } else if (c >= 'A' && c <= 'Z') {
            upper = 1;
            hexlow = 0;
            hexup &= c <= 'F';
        } else {
            return 0;
        }
    }
    return digit && (hexlow || hexup || (upper && lower));
}

static void cand_open(pg_scan_t *sc, const pg_cand_t *c)
{
    if (!sc->open.active) {
        sc->open.active = 1;
        sc->open.term = c->term;
        sc->open.esc = c->esc;
        sc->open.ch = '*';
        sc->open.type = PG_MASK_AI;
        sc->open.counted = 1;
    }
}

/* Candidate cut by the segment end: returns 1 if it was handled. */
static int cand_cut(pg_scan_t *sc, const pg_cand_t *c)
{
    const pg_policy_t *policy = sc->ctx->policy;
    uint8_t *b = sc->b;
    uint32_t len = c->ve - c->vs;
    if (!c->unterm || !sc->open_end || policy->ml_mode != PG_ML_MASK ||
        c->kind != PG_CAND_VALUE || c->term == PG_TERM_NONE) {
        return 0;
    }
    if (c->kl && key_harmless(b + c->ks, c->kl)) {
        return 1;                       /* head left alone: no scoring of a cut head */
    }
    if (len < PG_ML_MIN_VALUE_LEN) {
        if (head_harmless(b + c->vs, len)) {
            return 1;
        }
        unsigned flags = mask_all(sc, c->vs, c->ve, '*', 0);
        pg_scan_field_done(sc, PG_MASK_AI, c->vs, flags);
        if (c->kl > 0 || len > 0) {
            cand_open(sc, c);
        }
        return 1;
    }
    if (head_harmless(b + c->vs, len)) {
        return 1;
    }
    if (!pg_ml_should_score(b + c->vs, len)) {
        return 1;                                  /* plainly a number etc.   */
    }
    int hit = ml_decide(sc, c->kl ? b + c->ks : NULL, c->kl, c->vs, c->ve);
    if (!hit) {
        /* A low score on a head is weak evidence (a head is short on model
         * features, and a word-like head of a random token cannot be told
         * from a word): fail closed and mask it. */
        unsigned flags = mask_all(sc, c->vs, c->ve, '*', 0);
        pg_scan_field_done(sc, PG_MASK_AI, c->vs, flags);
        hit = 1;
    }
    if (hit) {
        cand_open(sc, c);
    }
    return 1;
}

static int is_token_char(uint8_t c)
{
    return pg_is_alnum(c) || c == '+' || c == '/' || c == '_' || c == '-' || c == '.' ||
           c == '~' || c == '%';
}

static int has_star(const uint8_t *b, uint32_t s, uint32_t e)
{
    for (uint32_t i = s; i < e; i++) {
        if (b[i] == '*') {
            return 1;
        }
    }
    return 0;
}

/* Token is a key name: followed by '=', by '"' + ':' or is a header name. */
static int token_is_key(const pg_scan_t *sc, uint32_t s, uint32_t e)
{
    const uint8_t *b = sc->b;
    uint32_t n = sc->n;
    if (e >= n) {
        return 0;
    }
    if (b[e] == '=') {
        return 1;
    }
    uint32_t p = e;
    if (b[p] == '\\' && p + 1 < n && b[p + 1] == '"') {
        p += 2;
    } else if (b[p] == '"') {
        p++;
    } else if (b[p] == ':') {
        return s == 0 ? sc->bol0 : b[s - 1] == '\n';
    } else {
        return 0;
    }
    while (p < n && pg_is_ws(b[p])) {
        p++;
    }
    return p < n && b[p] == ':';
}

static int token_in_cand(const pg_scan_t *sc, uint32_t s, uint32_t e)
{
    for (uint32_t i = 0; i < sc->ncand; i++) {
        const pg_cand_t *c = &sc->cand[i];
        if (c->kind != PG_CAND_TEXT && s < c->ve && e > c->vs) {
            return 1;
        }
    }
    return 0;
}

static void pass_ml(pg_scan_t *sc)
{
    uint8_t *b = sc->b;
    uint32_t n = sc->n;
    for (uint32_t i = 0; i < sc->ncand; i++) {
        const pg_cand_t *c = &sc->cand[i];
        if (c->kind != PG_CAND_VALUE || c->ve <= sc->base || has_star(b, c->vs, c->ve)) {
            continue;
        }
        if (cand_cut(sc, c)) {
            continue;
        }
        if (!ml_decide(sc, c->kl ? b + c->ks : NULL, c->kl, c->vs, c->ve) &&
            sc->ctx->policy->ml_mode == PG_ML_MASK && tokenish(b + c->vs, c->ve - c->vs) &&
            !(c->kl && key_harmless(b + c->ks, c->kl))) {
            unsigned flags = mask_all(sc, c->vs, c->ve, '*', 0);
            pg_scan_field_done(sc, PG_MASK_AI, c->vs, flags);
        }
    }
    uint32_t i = 0;
    while (i < n) {
        if (!is_token_char(b[i])) {
            i++;
            continue;
        }
        uint32_t s = i;
        while (i < n && is_token_char(b[i])) {
            i++;
        }
        uint32_t e = i;
        if (e - s < 16 || e <= sc->base || b[s] == '/' ||
            (s > 0 && b[s - 1] == '*') || (e < n && b[e] == '*') ||
            token_is_key(sc, s, e) || token_in_cand(sc, s, e)) {
            continue;
        }
        ml_decide(sc, NULL, 0, s, e);
    }
}

void pg_scan_text(pg_scan_t *sc)
{
    pass_keys(sc);
    pg_scan_freetext(sc);
    pass_ml(sc);
}

/* ------------------------------------------------------- continuation -- */
static uint32_t open_mask(const pg_open_t *open, uint8_t *b, uint32_t n, pg_open_t *still);

uint32_t pg_open_apply(const pg_open_t *open, uint8_t *b, uint32_t n, pg_open_t *still,
                       pg_rules_ctx_t *ctx, pg_result_t *res)
{
    uint32_t used = open_mask(open, b, n, still);
    if (used > 0 && !open->counted && open->type < PG_MASK_COUNT) {
        ctx->counts->masked[open->type]++;
        res->masked_fields++;
    }
    if (still->active && used > 0) {
        still->counted = 1;
    }
    return used;
}

static uint32_t open_mask(const pg_open_t *open, uint8_t *b, uint32_t n, pg_open_t *still)
{
    memset(still, 0, sizeof(*still));
    if (open == NULL || !open->active) {
        return 0;
    }
    uint8_t esc = open->esc;
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint8_t c = b[i];
        int stop = 0;
        switch (open->term) {
        case PG_TERM_FORM:   stop = is_form_term(c); break;
        case PG_TERM_QUOTE:  stop = c == '"'; break;
        case PG_TERM_HEADER: stop = c == '\r' || c == '\n'; break;
        case PG_TERM_JNUM:   stop = !is_num_char(c); break;
        case PG_TERM_PHONE:
            if (pg_is_digit(c)) {
                stop = esc >= 15;
                if (!stop) {
                    esc++;
                }
            } else {
                stop = !is_phone_sep(c);
            }
            break;
        case PG_TERM_JSTR:
            if (esc) {
                esc = 0;
            } else if (c == '\\') {
                esc = 1;
            } else {
                stop = c == '"';
            }
            break;
        case PG_TERM_SQUOTE:
            if (esc) {
                esc = 0;
            } else if (c == '\\') {
                esc = 1;
            } else {
                stop = c == '\'';
            }
            break;
        case PG_TERM_IBAN:   stop = !(is_iban_char(c) || c == ' '); break;
        case PG_TERM_PEM:    stop = c == '-'; break;
        case PG_TERM_JSTR_ESC:
            if (esc) {
                esc = 0;
                stop = c == '"';
            } else if (c == '\\') {
                if (i + 1 < n && b[i + 1] == '"') {
                    stop = 1;
                } else if (i + 1 < n) {
                    b[i] = open->ch;          /* escaped pair: mask both bytes */
                    i++;
                    c = b[i];
                } else {
                    esc = 1;
                }
            } else {
                stop = c == '"';
            }
            break;
        default:
            stop = 1;
            break;
        }
        if (stop) {
            return i;
        }
        if (open->term == PG_TERM_JNUM || open->term == PG_TERM_PHONE) {
            if (pg_is_digit(c)) {
                b[i] = open->term == PG_TERM_PHONE ? '*' : '0';
            }
        } else if (open->term == PG_TERM_IBAN || open->term == PG_TERM_PEM) {
            if (open->term == PG_TERM_IBAN ? is_iban_char(c) : !pg_is_ws(c)) {
                b[i] = open->ch;
            }
        } else {
            b[i] = open->ch;
        }
    }
    *still = *open;
    still->esc = esc;
    return n;
}

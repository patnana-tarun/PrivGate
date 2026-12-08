/*
 * pg_ml.c
 * ----------------------------------------------------------------------------
 * PrivGate on-device secret detector (FR-9): feature extraction + the model
 * exported by tools/ml/train_detector.py into pg_model_gen.c.
 *
 * pg_ml_features() is the C twin of tools/ml/features.py. Both compute the
 * same 33 features with the same double-precision operations in the same
 * order (counts -> ratios, sums from byte 0 to n-1 or from 0 to 255), so the
 * C and Python probabilities agree to ~1e-12 (tests/test_ml_parity.c).
 * Change both files together.
 *
 * Only the first PG_ML_MAX_VALUE_LEN bytes of the value (and of the key) are
 * looked at, so one call costs O(512) at most. Bytes, not Unicode.
 *
 * Pure C99 (gnu11), no allocation, no OS calls, re-entrant (no state).
 * ----------------------------------------------------------------------------
 */
#include <math.h>
#include <string.h>
#include "pg_ml.h"
#include "pg_model_gen.h"

#define PG_ML_NFEAT 33

#if PG_MODEL_GEN_NUM_FEATURES != PG_ML_NFEAT
#error "pg_model_gen.c was exported for a different feature vector"
#endif

/* Byte classes (same numbers as C_* in features.py). */
enum { PG_C_UPPER = 0, PG_C_LOWER, PG_C_DIGIT, PG_C_SYMBOL, PG_C_SPACE,
       PG_C_OTHER, PG_C_COUNT };

static const char *const feature_names[PG_ML_NFEAT] = {
    "log_len", "entropy", "entropy_ratio", "frac_upper", "frac_lower",
    "frac_digit", "frac_symbol", "frac_space", "frac_nonprint", "word_frac",
    "transition_rate", "max_run_frac", "distinct_ratio", "max_nonword_log",
    "mean_seg_log", "vowel_ratio", "bigram_cost", "digit_letter_rate",
    "case_switch_rate", "is_b64_charset", "is_hex", "has_pad", "jwt_shape",
    "uuid_shape", "iso_date_shape", "num_like", "hex_sep_shape",
    "prefix_token_shape", "url_path_shape", "max_consonant_log",
    "frac_pw_symbol", "key_secretish", "key_empty"
};

/* Letter-pair cost, one hex digit per pair: BIGRAM_COST[26*a + b] =
 * round(-log2 P(b|a)) clipped to 0..15, estimated from an English word list
 * by tools/ml/make_bigram_table.py (same string as features.BIGRAM_COST).
 * English words average ~3-4 per pair, random letters ~7. */
static const char BIGRAM_COST[26 * 26 + 1] =
    "a54587575a6353a5a34366786735883ab938b3893ac35749ac6d"
    "3b6b3cc34e45bb2b94644cee6b4785286828b57748b448577e6a"
    "475356687a945376822586767939aa33aa2bb3aa3ad4653dbd5d"
    "39b929443ba47549c3484c8d6a279928b93ba66739b5654c7e5b"
    "5645465aab845246953485b9c52aaa39aa4a9aaa29a99a299aaa"
    "4698279629747557c6376c7c5c387627892c737837c95557ab3c"
    "248a28ca3ec84733b95a4aae7d48443628496786589833679a79"
    "665576586a644245a344455778399929a43ca49934e3554d9d7d"
    "89aaaaaa7aa8aa9aaa990a9aaa366527683a665536a534578c5b"
    "484938943b65565479324a6f6c386a28a42cb68849f4455b7e58"
    "5555565a5a834375b334b8b8983cba1cbb2cd9db4bd98a68dd8d"
    "269638943c758438c5478b9c7a494b38952bb89953999356866a"
    "4545376739844444b5356968a738a91ba72b958848a998688b64";

/* Key stems that hint at a secret (see features.KEY_STEMS). */
static const char *const KEY_STEMS[] = {
    "key", "secret", "tok", "auth", "sess", "pass", "pwd", "sig", "cred",
    "priv", "bearer", "cookie"
};

/* Class of one byte. */
static int byte_class(uint8_t b)
{
    if (b >= 'A' && b <= 'Z') return PG_C_UPPER;
    if (b >= 'a' && b <= 'z') return PG_C_LOWER;
    if (b >= '0' && b <= '9') return PG_C_DIGIT;
    if (b == ' ' || b == '\t') return PG_C_SPACE;
    if (b >= 0x21 && b <= 0x7E) return PG_C_SYMBOL;
    return PG_C_OTHER;
}

/* Cost of the letter pair (a, b), both already lower case. */
static uint32_t bigram_cost(uint8_t a, uint8_t b)
{
    char h = BIGRAM_COST[26 * (a - 'a') + (b - 'a')];
    return (uint32_t)(h <= '9' ? h - '0' : h - 'a' + 10);
}

/* Word-like letter run: >= 3 letters, 20-70 % vowels, mean pair cost <= 5
 * (integer arithmetic, same as features._word_run_ok). */
static int word_run_ok(uint32_t len, uint32_t vowels, uint32_t cost)
{
    return len >= 3 && 5 * vowels >= len && 10 * vowels <= 7 * len &&
           cost <= 5 * (len - 1);
}

/* ASCII lower case of one byte. */
static uint8_t lower_byte(uint8_t b)
{
    return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32) : b;
}

/* 1 if b is a letter or a digit. */
static int is_alnum_byte(uint8_t b)
{
    return byte_class(b) <= PG_C_DIGIT;
}

/* 1 if b is a hexadecimal digit. */
static int is_hex_byte(uint8_t b)
{
    return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') ||
           (b >= 'A' && b <= 'F');
}

/* 1 if the key holds a secret-ish stem (case-insensitive). */
static double key_secretish(const uint8_t *key, uint32_t m)
{
    for (size_t s = 0; s < sizeof(KEY_STEMS) / sizeof(KEY_STEMS[0]); s++) {
        const char *stem = KEY_STEMS[s];
        uint32_t sl = (uint32_t)strlen(stem);
        for (uint32_t i = 0; i + sl <= m; i++) {
            uint32_t j = 0;
            while (j < sl && lower_byte(key[i + j]) == (uint8_t)stem[j]) {
                j++;
            }
            if (j < sl) {
                continue;
            }
            if (s == 7 && i + sl < m && lower_byte(key[i + sl]) == 'n') {
                continue;               /* "sig" followed by 'n': signal  */
            }
            return 1.0;
        }
    }
    return 0.0;
}

/* Three non-empty base64url parts joined by exactly two dots. */
static double jwt_shape(const uint8_t *v, uint32_t n)
{
    uint32_t dots = 0, part = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t b = v[i];
        if (b == '.') {
            if (part == 0) {
                return 0.0;
            }
            dots++;
            part = 0;
        } else if (is_alnum_byte(b) || b == '_' || b == '-') {
            part++;
        } else {
            return 0.0;
        }
    }
    return (n > 0 && dots == 2 && part > 0) ? 1.0 : 0.0;
}

/* 8-4-4-4-12 hexadecimal digits. */
static double uuid_shape(const uint8_t *v, uint32_t n)
{
    if (n != 36) {
        return 0.0;
    }
    for (uint32_t i = 0; i < n; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (v[i] != '-') {
                return 0.0;
            }
        } else if (!is_hex_byte(v[i])) {
            return 0.0;
        }
    }
    return 1.0;
}

/* Starts with YYYY-MM-DD. */
static double iso_date_shape(const uint8_t *v, uint32_t n)
{
    if (n < 10) {
        return 0.0;
    }
    for (uint32_t i = 0; i < 10; i++) {
        if (i == 4 || i == 7) {
            if (v[i] != '-') {
                return 0.0;
            }
        } else if (byte_class(v[i]) != PG_C_DIGIT) {
            return 0.0;
        }
    }
    return 1.0;
}

/* Lowercase/digit prefix starting with a letter and ending with the last
 * '_' or '-' of the first 16 bytes, followed by >= 12 letters/digits. */
static double prefix_token_shape(const uint8_t *v, uint32_t n)
{
    if (n == 0 || byte_class(v[0]) != PG_C_LOWER) {
        return 0.0;
    }
    int64_t last_sep = -1;
    uint32_t lim = n < 16 ? n : 16;
    for (uint32_t i = 0; i < lim; i++) {
        uint8_t b = v[i];
        int c = byte_class(b);
        if (b == '_' || b == '-') {
            last_sep = i;
        } else if (c != PG_C_LOWER && c != PG_C_DIGIT) {
            break;
        }
    }
    if (last_sep < 2) {
        return 0.0;
    }
    if ((int64_t)n - last_sep - 1 < 12) {
        return 0.0;
    }
    for (uint32_t i = (uint32_t)last_sep + 1; i < n; i++) {
        if (!is_alnum_byte(v[i])) {
            return 0.0;
        }
    }
    return 1.0;
}

/* 1 if "://" occurs in v. */
static int has_scheme_sep(const uint8_t *v, uint32_t n)
{
    for (uint32_t i = 0; i + 3 <= n; i++) {
        if (v[i] == ':' && v[i + 1] == '/' && v[i + 2] == '/') {
            return 1;
        }
    }
    return 0;
}

/* Character-set helpers for the whole-value flags. */
static int is_b64_byte(uint8_t b)
{
    return is_alnum_byte(b) || b == '+' || b == '/' || b == '=' ||
           b == '_' || b == '-';
}

static int is_pw_symbol(uint8_t b)
{
    switch (b) {
    case '!': case '@': case '$': case '^': case '&': case '*': case '~':
    case '|': case '<': case '>': case '{': case '}': case '[': case ']':
    case '?': case '\\': case '`':
        return 1;
    default:
        return 0;
    }
}

static int is_num_byte(uint8_t b)
{
    return (b >= '0' && b <= '9') || b == '+' || b == '-' || b == '.' ||
           b == ',' || b == ':' || b == 'e' || b == 'E' || b == ' ';
}

/* ---------------------------------------------------------------- API --- */

/* Number of features of the exported model. */
int pg_ml_num_features(void)
{
    return PG_ML_NFEAT;
}

/* Name of feature index (published in docs/ML_MODEL.md). */
const char *pg_ml_feature_name(int index)
{
    return (index >= 0 && index < PG_ML_NFEAT) ? feature_names[index] : "?";
}

/* Pre-filter: length >= 8 and not a plain number
 * ([+-]digits[.digits][(e|E)[+-]digits]). true/false/null are shorter than
 * 8 bytes and so are never scored either. Every other shape (UUIDs,
 * timestamps, words...) is left to the model. */
int pg_ml_should_score(const uint8_t *value, uint32_t value_len)
{
    if (value == NULL || value_len < PG_ML_MIN_VALUE_LEN) {
        return 0;
    }
    uint32_t n = value_len > PG_ML_MAX_VALUE_LEN ? PG_ML_MAX_VALUE_LEN : value_len;
    uint32_t i = 0, d = 0;
    if (value[i] == '+' || value[i] == '-') {
        i++;
    }
    while (i < n && byte_class(value[i]) == PG_C_DIGIT) {
        i++;
        d++;
    }
    if (i < n && value[i] == '.') {
        i++;
        while (i < n && byte_class(value[i]) == PG_C_DIGIT) {
            i++;
            d++;
        }
    }
    if (d > 0 && i < n && (value[i] == 'e' || value[i] == 'E')) {
        i++;
        if (i < n && (value[i] == '+' || value[i] == '-')) {
            i++;
        }
        uint32_t e = 0;
        while (i < n && byte_class(value[i]) == PG_C_DIGIT) {
            i++;
            e++;
        }
        if (e == 0) {
            return 1;
        }
    }
    return !(d > 0 && i == n);
}

/* Feature vector of (key, value); mirrors features.features(). */
int pg_ml_features(const uint8_t *key, uint32_t key_len,
                   const uint8_t *value, uint32_t value_len, double *out)
{
    uint32_t n = value_len > PG_ML_MAX_VALUE_LEN ? PG_ML_MAX_VALUE_LEN : value_len;
    const uint8_t *v = value;
    uint32_t counts[256];
    uint32_t cls_count[PG_C_COUNT] = {0};
    uint32_t trans = 0, run = 0, max_run = 0;
    uint32_t seg = 0, segs = 0, alnum = 0;
    uint32_t vowels = 0, letters = 0, letter_pairs = 0, cost_sum = 0;
    uint32_t case_switch = 0, digit_letter = 0;
    int all_b64 = 1, all_hex = 1, all_num = 1, all_hexsep = 1;
    uint32_t hexsep_seps = 0;
    uint32_t wr_len = 0, wr_vow = 0, wr_cost = 0, word_letters = 0;
    uint32_t cur_nw = 0, max_nw = 0, cons = 0, max_cons = 0, pw_sym = 0;
    int prev = -1;
    uint8_t prev_b = 0;

    if (v == NULL) {
        n = 0;
    }
    memset(counts, 0, sizeof(counts));
    for (int f = 0; f < PG_ML_NFEAT; f++) {
        out[f] = 0.0;
    }

    for (uint32_t i = 0; i < n; i++) {
        uint8_t b = v[i];
        int c = byte_class(b);
        counts[b]++;
        cls_count[c]++;
        /* class runs and transitions */
        if (i > 0 && c != prev) {
            trans++;
            run = 1;
        } else {
            run++;
        }
        if (run > max_run) {
            max_run = run;
        }
        /* letter/digit segments */
        if (c <= PG_C_DIGIT) {
            alnum++;
            if (seg == 0) {
                segs++;
            }
            seg++;
        } else {
            seg = 0;
        }
        /* letters: vowels, pairs, word runs (a run also ends at a
         * lower->upper change, so camelCase splits into words) */
        if (c == PG_C_UPPER || c == PG_C_LOWER) {
            uint8_t lb = lower_byte(b);
            int is_vowel = lb == 'a' || lb == 'e' || lb == 'i' || lb == 'o' ||
                           lb == 'u';
            uint32_t cost = 0;
            letters++;
            if (is_vowel) {
                vowels++;
                cons = 0;
            } else {
                cons++;
                if (cons > max_cons) {
                    max_cons = cons;
                }
            }
            if (prev == PG_C_UPPER || prev == PG_C_LOWER) {
                letter_pairs++;
                if (c != prev) {
                    case_switch++;
                }
                cost = bigram_cost(lower_byte(prev_b), lb);
                cost_sum += cost;
            } else if (prev == PG_C_DIGIT) {
                digit_letter++;
            }
            if (wr_len > 0 && !(prev == PG_C_LOWER && c == PG_C_UPPER)) {
                wr_len++;
                wr_cost += cost;
            } else {
                if (wr_len > 0) {               /* close the previous run */
                    if (word_run_ok(wr_len, wr_vow, wr_cost)) {
                        word_letters += wr_len;
                        if (cur_nw > max_nw) {
                            max_nw = cur_nw;
                        }
                        cur_nw = 0;
                    } else {
                        cur_nw += wr_len;
                    }
                }
                wr_len = 1;
                wr_vow = 0;
                wr_cost = 0;
            }
            if (is_vowel) {
                wr_vow++;
            }
        } else {
            cons = 0;
            if (wr_len > 0) {                   /* close the letter run */
                if (word_run_ok(wr_len, wr_vow, wr_cost)) {
                    word_letters += wr_len;
                    if (cur_nw > max_nw) {
                        max_nw = cur_nw;
                    }
                    cur_nw = 0;
                } else {
                    cur_nw += wr_len;
                }
            }
            if (c == PG_C_DIGIT) {
                cur_nw++;
            } else {
                if (cur_nw > max_nw) {
                    max_nw = cur_nw;
                }
                cur_nw = 0;
            }
            wr_len = 0;
            wr_vow = 0;
            wr_cost = 0;
            if (c == PG_C_DIGIT && (prev == PG_C_UPPER || prev == PG_C_LOWER)) {
                digit_letter++;
            }
        }
        /* whole-value character sets */
        if (!is_b64_byte(b)) {
            all_b64 = 0;
        }
        if (!is_hex_byte(b)) {
            all_hex = 0;
            if (b == ':' || b == '-' || b == '.') {
                hexsep_seps++;
            } else {
                all_hexsep = 0;
            }
        }
        if (!is_num_byte(b)) {
            all_num = 0;
        }
        if (is_pw_symbol(b)) {
            pw_sym++;
        }
        prev = c;
        prev_b = b;
    }
    if (wr_len > 0) {
        if (word_run_ok(wr_len, wr_vow, wr_cost)) {
            word_letters += wr_len;
        } else {
            cur_nw += wr_len;
        }
    }
    if (cur_nw > max_nw) {
        max_nw = cur_nw;
    }

    double nd = (double)n;
    double pairs = n > 1 ? (double)(n - 1) : 0.0;

    double entropy = 0.0;                   /* same order as Python: 0..255 */
    uint32_t distinct = 0;
    for (int c = 0; c < 256; c++) {
        if (counts[c]) {
            double p = (double)counts[c] / nd;
            entropy -= p * log2(p);
            distinct++;
        }
    }

    out[0] = log(1.0 + nd);
    out[1] = entropy;
    out[2] = n > 1 ? entropy / log2(nd) : 0.0;
    if (n > 0) {
        out[3] = (double)cls_count[PG_C_UPPER] / nd;
        out[4] = (double)cls_count[PG_C_LOWER] / nd;
        out[5] = (double)cls_count[PG_C_DIGIT] / nd;
        out[6] = (double)cls_count[PG_C_SYMBOL] / nd;
        out[7] = (double)cls_count[PG_C_SPACE] / nd;
        out[8] = (double)cls_count[PG_C_OTHER] / nd;
        out[9] = (double)word_letters / nd;
        out[11] = (double)max_run / nd;
        out[12] = (double)distinct / nd;
        out[30] = (double)pw_sym / nd;
    }
    if (n > 1) {
        out[10] = (double)trans / pairs;
        out[17] = (double)digit_letter / pairs;
    }
    out[13] = log(1.0 + (double)max_nw);
    if (segs > 0) {
        out[14] = log(1.0 + (double)alnum / (double)segs);
    }
    if (letters > 0) {
        out[15] = (double)vowels / (double)letters;
    }
    if (letter_pairs > 0) {
        out[16] = (double)cost_sum / (double)letter_pairs;
        out[18] = (double)case_switch / (double)letter_pairs;
    }
    if (n > 0) {
        out[19] = (double)all_b64;
        out[20] = (double)all_hex;
        out[21] = v[n - 1] == '=' ? 1.0 : 0.0;
        out[25] = (all_num && cls_count[PG_C_DIGIT] > 0) ? 1.0 : 0.0;
        out[26] = (all_hexsep && hexsep_seps > 0 && n > hexsep_seps) ? 1.0 : 0.0;
        out[28] = (v[0] == '/' || has_scheme_sep(v, n)) ? 1.0 : 0.0;
    }
    out[22] = jwt_shape(v, n);
    out[23] = uuid_shape(v, n);
    out[24] = iso_date_shape(v, n);
    out[27] = prefix_token_shape(v, n);
    out[29] = log(1.0 + (double)max_cons);

    uint32_t m = key == NULL ? 0 : key_len;
    if (m > PG_ML_MAX_VALUE_LEN) {
        m = PG_ML_MAX_VALUE_LEN;
    }
    out[31] = m > 0 ? key_secretish(key, m) : 0.0;
    out[32] = m == 0 ? 1.0 : 0.0;
    return PG_ML_NFEAT;
}

/* Model probability for a feature vector (the exported model). */
double pg_ml_predict(const double *features)
{
    return pg_model_gen_predict(features);
}

/* Features + model in one call (no allocation: the vector is on the stack). */
double pg_ml_score(const uint8_t *key, uint32_t key_len,
                   const uint8_t *value, uint32_t value_len)
{
    double features[PG_ML_MAX_FEATURES];
    pg_ml_features(key, key_len, value, value_len, features);
    return pg_ml_predict(features);
}

/* Identifier of the exported model, e.g. "logreg-v1 (33 features)". */
const char *pg_ml_model_name(void)
{
    return pg_model_gen_name();
}

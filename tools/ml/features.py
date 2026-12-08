"""
features.py
----------------------------------------------------------------------------
PrivGate secret detector: feature vector of one (key, value) pair.

This file is the Python twin of common/pg_ml.c (pg_ml_features). Both must
compute the SAME numbers with the SAME floating-point operations in the SAME
order, so the C model and the Python model agree to ~1e-12
(tests/test_ml_parity.c checks it on 10,000 samples).

Rules for editing:
  * work on BYTES (never Unicode); only the first MAX_VALUE_LEN bytes of the
    value (and of the key) are used;
  * every ratio is an integer count divided by an integer count, both
    converted to double, with an explicit guard for a zero denominator;
  * sums are accumulated in a fixed loop order (byte 0 .. n-1, or 0 .. 255);
  * change pg_ml.c in the same commit, then run `make host-test-ml`.

Standard library only (make_parity.py runs it with the system python3).
----------------------------------------------------------------------------
"""
import math

MAX_VALUE_LEN = 512   # PG_ML_MAX_VALUE_LEN
MIN_VALUE_LEN = 8     # PG_ML_MIN_VALUE_LEN

FEATURE_NAMES = [
    "log_len",            # 0  log(1 + n), n = bytes used (<= 512)
    "entropy",            # 1  Shannon entropy of the bytes, bits per byte
    "entropy_ratio",      # 2  entropy / log2(n): 1.0 = every byte different
    "frac_upper",         # 3  share of A-Z
    "frac_lower",         # 4  share of a-z
    "frac_digit",         # 5  share of 0-9
    "frac_symbol",        # 6  share of printable punctuation (no space)
    "frac_space",         # 7  share of ' ' and TAB (sentences, user agents)
    "frac_nonprint",      # 8  share of control bytes and bytes >= 0x80
    "word_frac",          # 9  bytes inside word-like letter runs / n
    "transition_rate",    # 10 adjacent bytes of a different class / (n - 1)
    "max_run_frac",       # 11 longest run of one class / n
    "distinct_ratio",     # 12 distinct byte values / n
    "max_nonword_log",    # 13 log(1 + longest letter/digit stretch outside words)
    "mean_seg_log",       # 14 log(1 + mean length of letter/digit runs)
    "vowel_ratio",        # 15 vowels (aeiou) / letters
    "bigram_cost",        # 16 mean letter-pair cost (English ~3.5, random ~7)
    "digit_letter_rate",  # 17 letter<->digit neighbours / (n - 1)
    "case_switch_rate",   # 18 letter pairs with different case / letter pairs
    "is_b64_charset",     # 19 only A-Z a-z 0-9 + / = _ -
    "is_hex",             # 20 only 0-9 a-f A-F
    "has_pad",            # 21 ends with '='
    "jwt_shape",          # 22 three non-empty base64url parts joined by '.'
    "uuid_shape",         # 23 8-4-4-4-12 hex digits
    "iso_date_shape",     # 24 starts with YYYY-MM-DD
    "num_like",           # 25 only digits and + - . , : e E space
    "hex_sep_shape",      # 26 hex digits with ':' '-' '.' separators (MAC, IP)
    "prefix_token_shape", # 27 short lowercase prefix + '_'/'-' + >= 12 alnum
    "url_path_shape",     # 28 contains "://" or starts with '/'
    "max_consonant_log",  # 29 log(1 + longest run of consonant letters)
    "frac_pw_symbol",     # 30 share of ! @ $ ^ & * ~ | < > { } [ ] ? \ `
    "key_secretish",      # 31 key contains key/secret/tok/auth/sess/pass/...
    "key_empty",          # 32 no key (bare token) or empty key
]
NUM_FEATURES = len(FEATURE_NAMES)

# Byte classes (same numbers as PG_C_* in pg_ml.c).
C_UPPER, C_LOWER, C_DIGIT, C_SYMBOL, C_SPACE, C_OTHER = 0, 1, 2, 3, 4, 5


def _make_class_table():
    """Class of every byte value 0..255."""
    table = []
    for b in range(256):
        if 0x41 <= b <= 0x5A:
            table.append(C_UPPER)
        elif 0x61 <= b <= 0x7A:
            table.append(C_LOWER)
        elif 0x30 <= b <= 0x39:
            table.append(C_DIGIT)
        elif b == 0x20 or b == 0x09:
            table.append(C_SPACE)
        elif 0x21 <= b <= 0x7E:
            table.append(C_SYMBOL)
        else:
            table.append(C_OTHER)
    return table


CLASS = _make_class_table()

# Letter-pair cost: BIGRAM_COST[26*a + b] (hex digit) = round(-log2 P(b|a))
# clipped to 0..15, from /usr/share/dict/words (tools/ml/make_bigram_table.py).
# English words average ~3-4 per pair, random letters ~7. pg_ml.c holds the
# same string.
BIGRAM_COST = bytes.fromhex("".join("0" + ch for ch in (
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
    "4545376739844444b5356968a738a91ba72b958848a998688b64"
)))


# Key stems that hint at a secret (matched case-insensitively anywhere in
# the key). "sig" only counts when not followed by 'n' (signal, design).
KEY_STEMS = (b"key", b"secret", b"tok", b"auth", b"sess", b"pass", b"pwd",
             b"sig", b"cred", b"priv", b"bearer", b"cookie")

B64_EXTRA = b"+/=_-"
HEX = b"0123456789abcdefABCDEF"
NUM_CHARS = b"0123456789+-.,:eE "
PW_SYMBOLS = b"!@$^&*~|<>{}[]?\\`"   # typical password symbols


def _lower(b):
    """ASCII lower case of one byte."""
    return b + 32 if 0x41 <= b <= 0x5A else b


def _is_alnum(b):
    return CLASS[b] <= C_DIGIT


def _is_hex(b):
    return b in HEX


def _key_secretish(key):
    """1.0 if the key (first 512 bytes, case-insensitive) holds a stem."""
    k = bytes(_lower(b) for b in key[:MAX_VALUE_LEN])
    m = len(k)
    for stem in KEY_STEMS:
        s = len(stem)
        for i in range(0, m - s + 1):
            if k[i:i + s] == stem:
                if stem == b"sig" and i + s < m and k[i + s] == 0x6E:
                    continue
                return 1.0
    return 0.0


def _jwt_shape(v):
    n = len(v)
    dots = 0
    part = 0
    for b in v:
        if b == 0x2E:
            if part == 0:
                return 0.0
            dots += 1
            part = 0
        elif _is_alnum(b) or b == 0x5F or b == 0x2D:
            part += 1
        else:
            return 0.0
    return 1.0 if (n > 0 and dots == 2 and part > 0) else 0.0


def _uuid_shape(v):
    if len(v) != 36:
        return 0.0
    for i, b in enumerate(v):
        if i in (8, 13, 18, 23):
            if b != 0x2D:
                return 0.0
        elif not _is_hex(b):
            return 0.0
    return 1.0


def _iso_date_shape(v):
    if len(v) < 10:
        return 0.0
    for i in range(10):
        b = v[i]
        if i == 4 or i == 7:
            if b != 0x2D:
                return 0.0
        elif CLASS[b] != C_DIGIT:
            return 0.0
    return 1.0


def _prefix_token_shape(v):
    """Lowercase/digit prefix starting with a letter, ending with the last
    '_' or '-' found in the first 16 bytes, then >= 12 letters/digits."""
    n = len(v)
    if n == 0 or CLASS[v[0]] != C_LOWER:
        return 0.0
    last_sep = -1
    lim = n if n < 16 else 16
    for i in range(lim):
        b = v[i]
        if b == 0x5F or b == 0x2D:
            last_sep = i
        elif CLASS[b] != C_LOWER and CLASS[b] != C_DIGIT:
            break
    if last_sep < 2:
        return 0.0
    if n - last_sep - 1 < 12:
        return 0.0
    for i in range(last_sep + 1, n):
        if not _is_alnum(v[i]):
            return 0.0
    return 1.0


def _word_run_ok(length, vowels, cost):
    """A letter run is word-like: >= 3 letters, 20-70 % vowels and a mean
    pair cost <= 5 (integer arithmetic, no rounding)."""
    return (length >= 3 and 5 * vowels >= length and 10 * vowels <= 7 * length
            and cost <= 5 * (length - 1))


def features(key, value):
    """Feature vector (list of NUM_FEATURES floats) for key (bytes or None)
    and value (bytes). Mirrors pg_ml_features() in common/pg_ml.c."""
    v = value[:MAX_VALUE_LEN]
    n = len(v)
    out = [0.0] * NUM_FEATURES

    counts = [0] * 256
    cls_count = [0] * 6
    trans = 0
    run = 0
    max_run = 0
    seg = 0
    segs = 0
    alnum = 0
    vowels = 0
    letters = 0
    letter_pairs = 0
    cost_sum = 0
    case_switch = 0
    digit_letter = 0
    all_b64 = 1
    all_hex = 1
    all_num = 1
    all_hexsep = 1
    hexsep_seps = 0
    wr_len = 0
    wr_vow = 0
    wr_cost = 0
    word_letters = 0
    cur_nw = 0
    max_nw = 0
    cons = 0
    max_cons = 0
    pw_sym = 0
    prev = -1
    prev_b = 0
    for i in range(n):
        b = v[i]
        c = CLASS[b]
        counts[b] += 1
        cls_count[c] += 1
        # class runs and transitions
        if i > 0 and c != prev:
            trans += 1
            run = 1
        else:
            run += 1
        if run > max_run:
            max_run = run
        # letter/digit segments
        if c <= C_DIGIT:
            alnum += 1
            if seg == 0:
                segs += 1
            seg += 1
        else:
            seg = 0
        # letters: vowels, pairs, word runs (a run also ends at a
        # lower->upper change, so camelCase splits into words)
        if c == C_UPPER or c == C_LOWER:
            letters += 1
            lb = _lower(b)
            is_vowel = lb in (0x61, 0x65, 0x69, 0x6F, 0x75)
            if is_vowel:
                vowels += 1
                cons = 0
            else:
                cons += 1
                if cons > max_cons:
                    max_cons = cons
            cost = 0
            if prev == C_UPPER or prev == C_LOWER:
                letter_pairs += 1
                if c != prev:
                    case_switch += 1
                cost = BIGRAM_COST[26 * (_lower(prev_b) - 97) + (lb - 97)]
                cost_sum += cost
            elif prev == C_DIGIT:
                digit_letter += 1
            if wr_len > 0 and not (prev == C_LOWER and c == C_UPPER):
                wr_len += 1
                wr_cost += cost
            else:
                if wr_len > 0:            # close the previous run
                    if _word_run_ok(wr_len, wr_vow, wr_cost):
                        word_letters += wr_len
                        if cur_nw > max_nw:
                            max_nw = cur_nw
                        cur_nw = 0
                    else:
                        cur_nw += wr_len
                wr_len = 1
                wr_vow = 0
                wr_cost = 0
            if is_vowel:
                wr_vow += 1
        else:
            cons = 0
            if wr_len > 0:                # close the letter run
                if _word_run_ok(wr_len, wr_vow, wr_cost):
                    word_letters += wr_len
                    if cur_nw > max_nw:
                        max_nw = cur_nw
                    cur_nw = 0
                else:
                    cur_nw += wr_len
            if c == C_DIGIT:
                cur_nw += 1
            else:
                if cur_nw > max_nw:
                    max_nw = cur_nw
                cur_nw = 0
            wr_len = 0
            wr_vow = 0
            wr_cost = 0
            if c == C_DIGIT and (prev == C_UPPER or prev == C_LOWER):
                digit_letter += 1
        # whole-value character sets
        if not (c <= C_DIGIT or b in B64_EXTRA):
            all_b64 = 0
        if not _is_hex(b):
            all_hex = 0
            if b == 0x3A or b == 0x2D or b == 0x2E:
                hexsep_seps += 1
            else:
                all_hexsep = 0
        if b not in NUM_CHARS:
            all_num = 0
        if b in PW_SYMBOLS:
            pw_sym += 1
        prev = c
        prev_b = b

    if wr_len > 0:
        if _word_run_ok(wr_len, wr_vow, wr_cost):
            word_letters += wr_len
        else:
            cur_nw += wr_len
    if cur_nw > max_nw:
        max_nw = cur_nw

    nd = float(n)
    pairs = float(n - 1) if n > 1 else 0.0

    entropy = 0.0
    if n > 0:
        for c in range(256):
            if counts[c]:
                p = float(counts[c]) / nd
                entropy -= p * math.log2(p)
    distinct = 0
    for c in range(256):
        if counts[c]:
            distinct += 1

    out[0] = math.log(1.0 + nd)
    out[1] = entropy
    out[2] = entropy / math.log2(nd) if n > 1 else 0.0
    if n > 0:
        out[3] = float(cls_count[C_UPPER]) / nd
        out[4] = float(cls_count[C_LOWER]) / nd
        out[5] = float(cls_count[C_DIGIT]) / nd
        out[6] = float(cls_count[C_SYMBOL]) / nd
        out[7] = float(cls_count[C_SPACE]) / nd
        out[8] = float(cls_count[C_OTHER]) / nd
        out[11] = float(max_run) / nd
        out[12] = float(distinct) / nd
        out[9] = float(word_letters) / nd
        out[30] = float(pw_sym) / nd
    if n > 1:
        out[10] = float(trans) / pairs
        out[17] = float(digit_letter) / pairs
    out[13] = math.log(1.0 + float(max_nw))
    if segs > 0:
        out[14] = math.log(1.0 + float(alnum) / float(segs))
    if letters > 0:
        out[15] = float(vowels) / float(letters)
    if letter_pairs > 0:
        out[16] = float(cost_sum) / float(letter_pairs)
        out[18] = float(case_switch) / float(letter_pairs)
    if n > 0:
        out[19] = float(all_b64)
        out[20] = float(all_hex)
        out[21] = 1.0 if v[n - 1] == 0x3D else 0.0
        out[25] = 1.0 if (all_num and cls_count[C_DIGIT] > 0) else 0.0
        out[26] = 1.0 if (all_hexsep and hexsep_seps > 0
                          and n > hexsep_seps) else 0.0
        out[28] = 1.0 if (v[0] == 0x2F or b"://" in v) else 0.0
    out[22] = _jwt_shape(v)
    out[23] = _uuid_shape(v)
    out[24] = _iso_date_shape(v)
    out[27] = _prefix_token_shape(v)
    out[29] = math.log(1.0 + float(max_cons))
    k = key if key is not None else b""
    out[31] = _key_secretish(k)
    out[32] = 1.0 if len(k) == 0 else 0.0
    return out


def should_score(value):
    """Mirror of pg_ml_should_score(): length >= 8 and not a plain number
    ([+-]digits[.digits][(e|E)[+-]digits]) nor true/false/null."""
    if len(value) < MIN_VALUE_LEN:
        return False
    v = value[:MAX_VALUE_LEN]
    n = len(v)
    i = 0
    if v[i] in b"+-":
        i += 1
    d = 0
    while i < n and CLASS[v[i]] == C_DIGIT:
        i += 1
        d += 1
    if i < n and v[i] == 0x2E:
        i += 1
        while i < n and CLASS[v[i]] == C_DIGIT:
            i += 1
            d += 1
    if d > 0 and i < n and v[i] in b"eE":
        i += 1
        if i < n and v[i] in b"+-":
            i += 1
        e = 0
        while i < n and CLASS[v[i]] == C_DIGIT:
            i += 1
            e += 1
        if e == 0:
            return True
    if d > 0 and i == n:
        return False
    return True


def predict(model, x):
    """Logistic regression with standardization folded into the weights,
    same operation order as pg_model_predict() in pg_model_gen.c."""
    w = model["weights"]
    z = model["bias"]
    for i in range(len(w)):
        z = z + w[i] * x[i]
    if z > 60.0:
        z = 60.0
    elif z < -60.0:
        z = -60.0
    return 1.0 / (1.0 + math.exp(-z))


def score(model, key, value):
    """features + predict."""
    return predict(model, features(key, value))

# PrivGate on-device secret detector (FR-9, NFR-8, AT-7)

The rules engine (`common/pg_rules.c`) masks every value it can identify by
key or format. **Every value the rules did not mask** (plus bare tokens of 16
or more characters, with no key) goes to `pg_ml_score()`. That function
returns the probability that the value is a secret or credential. The policy
then decides what happens: `standard` masks at ≥ 0.50, `strict` masks at
≥ 0.30, and `lenient` only counts the value as `ai_flagged`.

| | |
| --- | --- |
| Model | `logreg-v1 (33 features)`: logistic regression; the standardization is folded into the weights |
| Code on the target | `common/pg_ml.c` (features) + `common/pg_model_gen.c` (weights, generated). Plain C, no allocation, no OS calls, no ML runtime |
| Python twin | `tools/ml/features.py` (stdlib only) + `tools/ml/model.json` |
| Training data | synthetic, generated at run time: 22 training families; 10 families held out (never trained on) |
| C vs Python | 10,000 generated samples: **100 %** same decision at 0.30 and at 0.50, max \|Δp\| = **0** (bit-identical) |
| Cost | **631 ns** median per `pg_ml_score()` call on an x86 laptop (i7-13650HX, gcc -O2). The Pi number is **pending** |

All numbers on this page come from the runs listed in
[`results/ml/COMMANDS.txt`](../results/ml/COMMANDS.txt). The raw files are in
[`results/ml/`](../results/ml/).

---

## 1. How a value is scored

```text
value bytes (first 512) + key bytes ──► 33 features (pg_ml.c == features.py)
                                    ──► z = bias + Σ w[i]·x[i]   (i = 0..32, fixed order)
                                    ──► p = 1 / (1 + e^-z)        (z clamped to ±60)
```

* **Bytes, not Unicode.** At most `PG_ML_MAX_VALUE_LEN` = 512 bytes of the
  value are used, and 512 bytes of the key.
* **Pre-filter `pg_ml_should_score()`.** It returns 1 when the value is at
  least 8 bytes long and is not a plain number
  (`[+-]digits[.digits][(e|E)[+-]digits]`). `true`, `false` and `null` are
  shorter than 8 bytes, so they are never scored either. Every other shape
  (UUIDs, timestamps, words, hostnames) is left to the model on purpose: the
  model learned those shapes, and the per-family tables below show the
  result. A value the pre-filter skips is never masked by the model. In the
  tables it counts as a miss for a secret and as a correct pass for a decoy.
* **Parity by construction.** Every ratio is an integer count divided by an
  integer count, in double precision. Sums run in the same order in both
  languages. The letter-pair table is integer. The only libm calls are
  `log`, `log2` and `exp`. On x86-64 with gcc, the C result is
  **bit-identical** to Python's. On aarch64 the compiler may fuse
  `a*b+c` into one FMA instruction (gcc's default in gnu11), which can change
  the last bit. That is far below the 1e-9 tolerance of the parity test.

## 2. Features

`Weight (raw units)` is the exported weight, applied to the raw feature
value. `Weight × train std` is the effect of one standard deviation of that
feature, so you can compare these numbers with each other. Several features
are correlated, so a single weight should not be read on its own. For
example, `word_frac` gets a positive weight, but `max_nonword_log`,
`mean_seg_log` and `transition_rate` absorb most of the word signal.
`frac_nonprint` is 0 in all training data, so its weight is 0.

| # | Feature | Meaning | Weight (raw units) | Weight × train std |
|---:|---|---|---:|---:|
| 0 | `log_len` | log(1 + n), n = bytes used (<= 512) | -1.523 | -1.09 |
| 1 | `entropy` | Shannon entropy of the bytes, bits per byte | -1.019 | -0.75 |
| 2 | `entropy_ratio` | entropy / log2(n): 1.0 = every byte different | 15.19 | +1.49 |
| 3 | `frac_upper` | share of A-Z | -0.0337 | -0.01 |
| 4 | `frac_lower` | share of a-z | 1.718 | +0.52 |
| 5 | `frac_digit` | share of 0-9 | 3.088 | +0.79 |
| 6 | `frac_symbol` | share of printable punctuation (no space) | -17.05 | -1.40 |
| 7 | `frac_space` | share of ' ' and TAB (sentences, user agents) | -107.3 | -5.10 |
| 8 | `frac_nonprint` | share of control bytes and bytes >= 0x80 | 0 | +0.00 |
| 9 | `word_frac` | bytes inside word-like letter runs / n | 13.41 | +4.63 |
| 10 | `transition_rate` | adjacent bytes of a different class / (n - 1) | 35.4 | +5.76 |
| 11 | `max_run_frac` | longest run of one class / n | 3.993 | +0.57 |
| 12 | `distinct_ratio` | distinct byte values / n | 3.67 | +0.73 |
| 13 | `max_nonword_log` | log(1 + longest letter/digit stretch outside words) | 6.168 | +7.02 |
| 14 | `mean_seg_log` | log(1 + mean length of letter/digit runs) | 5.674 | +4.74 |
| 15 | `vowel_ratio` | vowels (aeiou) / letters | -1.16 | -0.19 |
| 16 | `bigram_cost` | mean letter-pair cost (English ~3.5, random ~7) | -0.1164 | -0.30 |
| 17 | `digit_letter_rate` | letter<->digit neighbours / (n - 1) | -25.06 | -4.38 |
| 18 | `case_switch_rate` | letter pairs with different case / letter pairs | -1.867 | -0.41 |
| 19 | `is_b64_charset` | only A-Z a-z 0-9 + / = _ - | -0.09766 | -0.05 |
| 20 | `is_hex` | only 0-9 a-f A-F | 14.53 | +3.08 |
| 21 | `has_pad` | ends with '=' | 9.096 | +1.48 |
| 22 | `jwt_shape` | three non-empty base64url parts joined by '.' | -3.378 | -0.93 |
| 23 | `uuid_shape` | 8-4-4-4-12 hex digits | -4.378 | -0.93 |
| 24 | `iso_date_shape` | starts with YYYY-MM-DD | -0.2655 | -0.06 |
| 25 | `num_like` | only digits and + - . , : e E space | 1.353 | +0.26 |
| 26 | `hex_sep_shape` | hex digits with ':' '-' '.' separators (MAC, IP) | -2.142 | -0.57 |
| 27 | `prefix_token_shape` | short lowercase prefix + '_'/'-' + >= 12 alnum | 7.277 | +1.55 |
| 28 | `url_path_shape` | contains "://" or starts with '/' | -5.336 | -1.14 |
| 29 | `max_consonant_log` | log(1 + longest run of consonant letters) | 2.342 | +1.31 |
| 30 | `frac_pw_symbol` | share of ! @ $ ^ & * ~ \| < > { } [ ] ? \ ` | 105.3 | +1.50 |
| 31 | `key_secretish` | key contains key/secret/tok/auth/sess/pass/pwd/sig/cred/priv/bearer/cookie | 0.3465 | +0.13 |
| 32 | `key_empty` | no key (bare token) or empty key | 0.2837 | +0.12 |
| | bias | | -51.51 | |

Notes on some features:

* **Word-like run.** A word-like run is a run of letters that splits at a
  lower→upper change, so camelCase falls apart into words. It counts when it
  has at least 3 letters, 20-70 % vowels, and a mean letter-pair cost of 5 or
  less.
* **Letter-pair cost.** The cost is `round(-log2 P(b|a))`, clipped to 0..15.
  It was estimated once from `/usr/share/dict/words` by
  `tools/ml/make_bigram_table.py`. The 676-entry table is a hex string in
  both `features.py` and `pg_ml.c`, so builds do not need the word list.
* **Key stems.** The stem `sig` only counts when it is not followed by `n`,
  so `signal` and `design` do not count. **The key features do not dominate**
  (+0.13 and +0.12 per standard deviation). During training, both classes
  get neutral keys (`data`, `blob`, `x`, `v`, `diag_blob`, `payload`, `ctx`,
  …), empty keys, telemetry keys, and secret-ish keys. Decoys get names such
  as `session_start`, `token_type` and `key_count`. On CredData, scoring with
  and without the key gives almost the same numbers (section 6).

## 3. Training data: named synthetic families

`tools/ml/gen_data.py` generates every value in memory from a seeded
`random.Random`. Nothing is written to the repo. Provider-shaped values (the
`aws_shaped` family) exist only in memory or in the ignored build folder.
Their prefixes are assembled from pieces, so no committed file matches a real
provider format. Each sample is (key, value, label), and the key is drawn as
described in section 2.

| Role | Positive families (secrets) | Negative families (telemetry decoys) |
| --- | --- | --- |
| **Training** (seed 1, 3,000 each) | `b64_random`, `hex_key` (32/40/64), `urlsafe_token`, `jwt`, `prefixed_key` (invented prefixes: `tok_`, `pgk-`, `key_live_`, …), `human_password`, `session_id` | `uuid`, `iso_timestamp`, `number`, `speed`, `compass`, `fault_codes`, `hostname`, `url_path`, `version`, `enum_word`, `sentence`, `hex_color`, `can_id`, `identifier`, `device_name` |
| **Held out, dev** (never trained) | `base32_otp`, `aws_shaped` (20-char upper+digit id, 40-char secret), `pm_password` (password-manager style) | `mqtt_topic`, `user_agent`, `mac_address` |
| **Held out, final** (never trained, not used for tuning) | `basic_auth_b64`, `hex_0x_privkey` | `gps_pair`, `signal_dump` |

The test set uses seed 2 with 1,500 samples per family. The training and
test values come from different random streams.

### How the model was developed (honest history)

1. **v0 (31 features)** was evaluated once on the dev held-out families
   (`results/ml/v0_first_run/`). In-distribution it looked excellent (recall
   0.9965, FPR 0.0042 at 0.50), but on the held-out families it was poor:
   recall 0.648, FPR 0.178. The cause was a "number of character classes"
   feature that taught it "upper+digit only = decoy" and "has `/` = secret".
2. Before any feature change, the **final held-out families were added**
   and kept out of every development run (`train_detector.py` without
   `--final`).
3. **v1** dropped that feature and added `word_frac`, `bigram_cost`,
   `max_nonword_log`, `max_consonant_log` and `frac_pw_symbol`. A depth-2
   polynomial LR and a 16-unit MLP both scored better in-distribution but
   **worse** on the held-out families (for example `pm_password` recall
   dropped to 0.19-0.22). That is why the shipped model is linear.
4. The first `--final` run produced `results/ml/v1_before_device_name/`.
5. The rules-engine engineer reported that `device=bench-07` was masked
   under `standard`. I added the training family `device_name`. It is
   appended last, so every other family keeps exactly the same samples. Then
   I retrained (section 5.3). That run was the second time the final
   families were evaluated.

## 4. Model choice

All four models were trained on the same data and tested on the same values.
P = precision, R = recall.

| Model | In-dist @0.50 P / R / FPR | Held-out (all 10) @0.50 P / R / FPR | Held-out AUC | Export |
| --- | --- | --- | --- | --- |
| **Logistic regression (shipped)** | 0.9765 / 0.9832 / 0.0116 | **0.9380 / 0.9284 / 0.0613** | **0.9845** | 33 weights |
| Gradient boosting, 100 trees × depth 3 | 1.0000 / 0.9988 / 0.0000 | 0.8661 / 0.9329 / 0.1443 | 0.9719 | 100 trees (would need m2cgen) |
| Decision tree, depth 6 | 0.9957 / 0.9973 / 0.0021 | 0.8261 / 0.9329 / 0.1964 | 0.8581 | one depth-6 tree |
| Entropy-only baseline (the old stub) | 0.6156 / 0.8370 / 0.2566 | 0.6037 / 0.8484 / 0.5569 | 0.5947 | 2 numbers |

The trees fit the training families almost perfectly but fire much more
often on decoy formats they have not seen. LR has the best held-out FPR and
AUC, and it is the simplest export. No tree is exported, so m2cgen is **not**
used.

This also answers *"Isn't a small model just regex?"*. The model has no rule
for base32, the AWS-shaped strings, password-manager passwords, Basic-auth
base64 or `0x` private keys. It catches 81-100 % of them (table 5.1) from
shape features alone. The entropy-only heuristic flags 56 % of held-out
decoys.

## 5. Results (shipped model, `results/ml/metrics.json`)

### 5.1 Per family (test set: 1,500 generated values each)

The rate counts every generated value. A value the pre-filter skipped counts
as "not masked".

| Family | Class | Split | Scored | Rate @0.50 | Rate @0.30 |
| --- | --- | --- | ---: | ---: | ---: |
| b64_random | secret | train | 1500 | recall 0.9987 | 0.9993 |
| hex_key | secret | train | 1500 | recall 1.0000 | 1.0000 |
| urlsafe_token | secret | train | 1500 | recall 0.9967 | 0.9993 |
| jwt | secret | train | 1500 | recall 1.0000 | 1.0000 |
| prefixed_key | secret | train | 1500 | recall 1.0000 | 1.0000 |
| human_password | secret | train | 1500 | recall 0.8913 | 0.9320 |
| session_id | secret | train | 1500 | recall 0.9960 | 0.9987 |
| **base32_otp** | secret | **held out (dev)** | 1500 | recall **0.8060** | 0.8767 |
| **aws_shaped** | secret | **held out (dev)** | 1500 | recall **0.8580** | 0.9293 |
| **pm_password** | secret | **held out (dev)** | 1500 | recall **0.9780** | 0.9813 |
| **basic_auth_b64** | secret | **held out (final)** | 1500 | recall **1.0000** | 1.0000 |
| **hex_0x_privkey** | secret | **held out (final)** | 1500 | recall **1.0000** | 1.0000 |
| uuid | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| iso_timestamp | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| number | decoy | train | 547 (953 pre-filtered) | FPR 0.0000 | 0.0000 |
| speed | decoy | train | 1346 | FPR 0.0567 | 0.0653 |
| compass | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| fault_codes | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| hostname | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| url_path | decoy | train | 1490 | FPR 0.0000 | 0.0013 |
| version | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| enum_word | decoy | train | 1500 | FPR 0.0180 | 0.0373 |
| sentence | decoy | train | 1500 | FPR 0.0000 | 0.0000 |
| hex_color | decoy | train | 1500 | FPR 0.0180 | 0.0427 |
| can_id | decoy | train | 1500 | FPR 0.0587 | 0.1147 |
| identifier | decoy | train | 1500 | FPR 0.0087 | 0.0327 |
| device_name | decoy | train | 1500 | FPR 0.0053 | 0.0260 |
| **mqtt_topic** | decoy | **held out (dev)** | 1500 | FPR **0.0220** | 0.1680 |
| **user_agent** | decoy | **held out (dev)** | 1500 | FPR **0.0047** | 0.0173 |
| **mac_address** | decoy | **held out (dev)** | 1500 | FPR **0.0000** | 0.0000 |
| **gps_pair** | decoy | **held out (final)** | 1500 | FPR **0.0000** | 0.0000 |
| **signal_dump** | decoy | **held out (final)** | 1500 | FPR **0.2800** | 0.4633 |

### 5.2 Overall, at the two policy thresholds

The precision values depend on the mix of families (equal counts per
family), not on real traffic.

| Set | Threshold | Precision | Recall | FPR | AUC |
| --- | --- | ---: | ---: | ---: | ---: |
| In-distribution (22 families) | 0.50 (standard) | 0.9765 | 0.9832 | 0.0116 | 0.9986 |
| | 0.30 (strict) | 0.9559 | 0.9899 | 0.0224 | |
| Held out, dev (6 families) | 0.50 | 0.9900 | 0.8807 | 0.0089 | 0.9875 |
| | 0.30 | 0.9377 | 0.9291 | 0.0618 | |
| Held out, final (4 families) | 0.50 | 0.8772 | 1.0000 | 0.1400 | 1.0000 |
| | 0.30 | 0.8119 | 1.0000 | 0.2317 | |
| Held out, all 10 | 0.50 | 0.9380 | 0.9284 | 0.0613 | 0.9845 |
| | 0.30 | 0.8807 | 0.9575 | 0.1297 | |

The full threshold sweep from 0.05 to 0.95 is in `results/ml/thresholds.csv`.

### 5.3 Before / after the `device_name` family

| | Before | After |
| --- | ---: | ---: |
| `device=bench-07` score | 0.689 (masked under standard) | 0.378 |
| `bench-07`, no key | 0.741 | 0.446 |
| `device_name` FPR @0.50 / @0.30 | 0.0407 / 0.0953 | 0.0053 / 0.0260 |
| In-dist P / R / FPR @0.50 | 0.9773 / 0.9833 / 0.0121 | 0.9765 / 0.9832 / 0.0116 |
| Held out dev R / FPR @0.50 | 0.8789 / 0.0364 | 0.8807 / 0.0089 |
| Held out final R / FPR @0.50 | 1.0000 / 0.1003 | 1.0000 / 0.1400 |
| Held out all R / FPR @0.50 | 0.9273 / 0.0620 | 0.9284 / 0.0613 |
| Held out all R / FPR @0.30 | 0.9564 / 0.1296 | 0.9575 / 0.1297 |

Overall held-out results stayed as good (`mqtt_topic` FPR went from 0.103 to
0.022). `signal_dump` got worse (FPR 0.20 → 0.28). The "before" files are in
`results/ml/v1_before_device_name/`.

### 5.4 C / Python parity and cost (AT-7)

`make host-test-ml` writes 10,000 generated samples with `make_parity.py`,
using the system `python3` and the stdlib only. The samples cover all 32
families in about equal shares, plus edge cases: NULL and empty keys, values
of 0-8 bytes, values of 513-2,000 bytes, non-ASCII and control bytes,
escapes, keys over 500 bytes, mixed-case keys, and number-like strings.
`tests/test_ml_parity.c` then recomputes them in C.
Output (`results/ml/parity_x86.txt`):

```text
[ml-parity] SUMMARY model="logreg-v1 (33 features)" samples=10000 scored=9293 agree@0.30=100.00% agree@0.50=100.00% max_dp=0 ns_per_call median=631 p99=7353 mean=1024 (timer 11 ns, 50000 calls) PASS
```

* Decision agreement is 100.00 % at both thresholds, `should_score`
  agreement is 10,000/10,000, and the max |Δp| is 0. It also passes under
  ASan/UBSan.
* Timing was measured on an Intel i7-13650HX laptop, gcc 13 -O2, 5 passes
  over the 10,000 samples. One `pg_ml_score()` call takes **631 ns median**
  and **7.4 µs p99** (the p99 values are 512-byte values with 500+ byte
  keys). The mean over back-to-back calls is 1.0 µs. The cost is O(n) in the
  value length, capped at 512 bytes.
* **Raspberry Pi / QNX: pending.** Please run the same binary on the Pi and
  add the number here.

## 6. Out-of-domain benchmark: CredData (PARTIAL run)

`tools/ml/eval_public.py` clones Samsung CredData into `tools/ml/data_ext/`,
which is ignored. It fetches the labelled repositories at their pinned
commits and cuts out each labelled single-line value (GroundTruth T/F). It
guesses the key from the identifier just before the value, and scores it
with `features.py` + `model.json`. Only aggregate numbers are written
(`results/ml/public_creddata.json`). The values are never stored and never
trained on.

**This is a partial run:** 40 of 330 repositories were requested (those with
the most true credentials) and 31 were fetched before the timeout. That gave
6,970 labelled values, of which 4,250 are true credentials. CredData comes
from **source code, not network payloads**, so treat this as an
out-of-domain test.

| Set (6,970 values) | Threshold | Precision | Recall | FPR |
| --- | --- | ---: | ---: | ---: |
| With guessed key | 0.50 | 0.8078 | 0.4054 | 0.1507 |
| | 0.30 | 0.8148 | 0.4409 | 0.1566 |
| Value only (no key) | 0.50 | 0.8082 | 0.4066 | 0.1507 |
| Without the `UUID` category | 0.50 | 0.8078 | 0.5578 | 0.1559 |
| | 0.30 | 0.8148 | 0.6067 | 0.1620 |

Recall by CredData category at 0.50 (positives / negatives / recall / FPR):

| Category | Pos | Neg | Recall | FPR |
| --- | ---: | ---: | ---: | ---: |
| Token | 230 | 71 | 0.9304 | 0.2113 |
| Key | 123 | 657 | 0.9512 | 0.2070 |
| Nonce | 119 | 35 | 0.9832 | 0.0286 |
| JSON Web Token | 41 | 5 | 1.0000 | 1.0000 |
| Secret | 61 | 32 | 0.7705 | 0.0312 |
| Auth | 104 | 396 | 0.5481 | 0.0960 |
| Password | 891 | 447 | 0.1953 | 0.2215 |
| URL Credentials | 112 | 36 | 0.0804 | 0.1389 |
| AWS Client ID | 97 | 0 | 0.1856 | – |
| UUID | 1135 | 64 | 0.0000 | 0.0000 |

What this shows:

* **Random-looking tokens, keys and nonces generalize well** (recall
  0.93-0.98).
* **UUIDs are decoys by design.** PrivGate treats a UUID as a request id, so
  UUID-shaped credentials are never caught. That category alone is 1,135 of
  the 4,250 positives.
* **Source-code passwords are mostly short, wordy or placeholder-like**
  (`admin123`-style). The model misses 80 % of them, and in the gateway the
  rules engine catches them by key name instead (`password=`, `pwd=`).
* Only 18.6 % of AWS client ids were caught. Within the synthetic
  `aws_shaped` family the share was higher, so the real ids differ from the
  synthetic ones.
* **No baseline was run.** detect-secrets / CredSweeper on the same values
  is still open.

## 7. Limitations (Responsible AI)

* **Known false negatives.**
  * About 11 % of human-style passwords (`human_password` recall 0.891).
  * 19 % of base32 OTP secrets and 14 % of AWS-shaped strings at 0.50.
  * Every UUID-shaped secret.
  * Short or wordy passwords in general (CredData: 20 % recall).
  * Anything under 8 bytes, and pure numbers (PINs), which the pre-filter
    skips by design.
* **Known false positives.**
  * `signal_dump` (`EngineSpeed=1450rpm;…`): 28 % at 0.50.
  * `can_id`: 5.9 %. `0x`-prefixed 8-hex ids look like hex keys.
  * `speed` with unit-number-unit mixes: 5.7 %.
  * `mqtt_topic`: 2.2 % (16.8 % at 0.30).
  * Hex or base64 build hashes and trace ids, which look the same as hex
    keys (not in the test set, expected to fire).
* **Synthetic training.** The families are what we thought of. A new shape
  will behave like its nearest family. The held-out tests measure this
  effect but do not remove it. The final held-out families have now been
  evaluated twice (section 3, steps 4-5).
* **Masking on a false positive** only replaces a harmless value with mask
  bytes of the same length. The packet stays valid. Every decision is
  counted (`ml_scored`, `masked.ai`, `ai_flagged`), and `ai_catches` shows
  the key name, length and score, never the value.
* **Non-ASCII bytes** are counted (`frac_nonprint`), but the training data
  has none, so they do not change the score.

## 8. Thresholds

The policy defaults are `standard` = 0.50 and `strict` = 0.30
(`pg_policy.c`). They were fixed before the final run, and I keep them.
For reference, from `thresholds.csv`, on all 10 held-out families:

* At 0.30, recall is 0.958 and FPR is 0.130.
* At 0.40, recall is 0.943 and FPR is 0.091.
* At 0.50, recall is 0.928 and FPR is 0.061.

Note that under `strict`, `bench-07` (0.378 / 0.446) **is** still masked.

## 9. Files and commands

| File | Role |
| --- | --- |
| `common/pg_ml.c` | features + API (`pg_ml.h` unchanged) |
| `common/pg_model_gen.c/.h` | GENERATED weights, `pg_model_gen_predict()`, model name |
| `tools/ml/features.py` | Python twin of the features (stdlib) |
| `tools/ml/gen_data.py` | named synthetic families (stdlib) |
| `tools/ml/train_detector.py` | train / compare / evaluate / export (.venv) |
| `tools/ml/make_parity.py` | 10,000-sample parity file (stdlib) |
| `tools/ml/make_bigram_table.py` | letter-pair cost table (stdlib, run once) |
| `tools/ml/eval_public.py` | CredData out-of-domain benchmark |
| `tools/ml/model.json` | weights + feature names |
| `tests/test_ml_parity.c` | AT-7 parity + sanity cases + ns per call |
| `mk/ml.mk` | `host-test-ml` (in `make host-test`), `ml-train`, `ml-eval-public` |

```sh
make host-test-ml      # parity + timing, needs only gcc and python3
make ml-train          # retrain + export (needs .venv with scikit-learn)
make ml-eval-public    # CredData, downloads into tools/ml/data_ext/ (ignored)
```

When you change a feature: change `features.py` and `pg_ml.c` together, run
`make ml-train` and then `make host-test-ml`. `pg_ml.c` refuses to compile
against a `pg_model_gen.h` that has a different feature count.

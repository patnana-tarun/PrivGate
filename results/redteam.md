# PrivGate red-team report

Date: 2026-12-09
Scope: the C rules engine (`common/pg_rules.c`, `common/pg_rules_text.c`) with the
shipped ML model (`logreg-v1 (33 features)`), on plaintext HTTP/1.x, JSON and MQTT
3.1.1 over IPv4. TLS, IPv6, MQTT 5 and full TCP reassembly are out of scope (non-goals).

## Method

1. Worked on a private WSL copy (`~/pg_red`). `make host-test` passed before any change.
2. Wrote a throw-away harness that sends about 80 hand-made payloads through
   `pg_sanitize()` under the `standard` policy with the real model, then prints input and
   output side by side. MQTT packets were built byte by byte: CONNECT with will, username and
   password, multi-byte remaining length, two PUBLISH packets in one segment, QoS 1, and a
   truncated packet.
3. For each leak, made a minimal fix that keeps the length the same and allocates nothing
   (`common/`). Then added these tests in `tests/test_rules.c`:
   - rule-table cases (rules only, ML flag-only);
   - continuation canaries (split at every position across 2 TCP segments, FR-10);
   - leak regressions with the real model at every split position.
4. Added 4 split cases to `tools/gen_canary_pcaps.py` and regenerated
   `tests/datasets/canary_*` (`make canary-data`). Then regenerated
   `tests/golden/replay.sha256` with `tools/golden.sh --update`. The masking really changed:
   lenient now masks JWTs through the new rule. Before, lenient only flagged them through
   the ML.
5. Re-synced and ran `make host-test` and `make sanitize-test`: both end with
   `ALL TEST TARGETS PASSED`. `tools/golden.sh --check`: all 39 outputs match. ML C/Python
   parity: 100 % (the weights were not changed).

## Attacks

Legend: OK = masked before; LEAK = the secret (or part of it) survived; ML = masked only
because the model happened to score it (no rule).

| # | Attack | Before | Fix | Test |
|---|--------|--------|-----|------|
| 1 | `PASSWORD=`, `Pass_Word=`, `pwd=`, `passwd=`, `secret=` (form) | OK (`Pass_Word` ML only) | `pass_word` key | rule case `passWord` |
| 2 | `api-key`, `x-api-key`, `apikey`, `access_token`, `refresh_token`, `client_secret` | OK | - | existing |
| 3 | `Authorization:  Basic`, tab after `Bearer`, lowercase `bearer  x`, `Proxy-Authorization` | OK | - | existing |
| 4 | `Set-Cookie`, `X-Auth-Token`, lowercase `x-api-key` header | OK | - | existing |
| 5 | JSON camelCase keys: `accessToken`, `clientSecret`, `refreshToken`, `userPassword`, `dbPassword`, `authToken`, `privateKey`, `apiSecret`, `sessionToken`, `Pass-Word` | **LEAK** | camelCase split in `classify_key` / `norm_key` (fallback after the plain name) | rule case; canary `clientSecret`; regression 8 `refreshToken`; generator `json camelCase *` |
| 6 | URL-encoded keys `pass%77ord=`, `user%5Bpassword%5D=` | **LEAK** | `decode_key` (%XX), `%` allowed in form keys | rule case; canary `pass%77ord`; generator `query url-encoded` |
| 7 | `password%3Dvalue` (encoded `=`) | ML | - (double encoding, see limits) | - |
| 8 | JSON key with unicode escapes `"password"` | **LEAK** | `decode_key` (\u00XX), `\u` allowed in JSON keys | rule case; regression 8 |
| 9 | escaped quotes / `\\` / `"` inside values | OK | - | existing |
| 10 | nested objects / arrays of members | OK | - | existing |
| 11 | number value (`"password":12345678`, `-1e5`) | OK | - | existing |
| 12 | newline / tab between key, colon and value | OK | - | - |
| 13 | single-quoted members `{'password':'x'}` | **LEAK** | `json_member` accepts `'`, new `PG_TERM_SQUOTE` | rule case; canary |
| 14 | sensitive key with an array value `"password":["a","b"]`, `"pin":[1,2]` | **LEAK** | mask every scalar element | rule case; canary |
| 15 | sensitive key with an object value `"token":{"v":"x"}` | **LEAK** | not fixed (limit L1) | - |
| 16 | form body with `+` and `&` | OK | - | - |
| 17 | `GET /login?password=...` (request line) | OK | - | existing |
| 18 | multipart `name="password"` / unquoted `name=password` | OK / **LEAK** | unquoted `name=` in `multipart_part` | rule case |
| 19 | folded / indented header line, YAML `  password: x` | **LEAK** | indented `key: value` lines in `pass_keys` | rule cases; canary YAML |
| 20 | env style `DB_PASS=`, `MQTT_PASS=` | **LEAK** | `_pass` suffix | rule case |
| 21 | HTTP pipelining (two requests in one segment) | OK | - | - |
| 22 | chunked body with the key and value in different chunks | **LEAK** | not fixed (limit L2) | - |
| 23 | URL userinfo `http://admin:pw@`, `mqtt://u:pw@`, `postgres://u:pw@` | **LEAK** (the email rule caught some) | `detect_userinfo` | rule cases (+ port decoy); canary; regression 8; generator `json url userinfo` |
| 24 | MQTT CONNECT with will message, username / password flags | OK | - | existing |
| 25 | MQTT remaining length as a multi-byte varint (412 bytes) | OK | - | - |
| 26 | two PUBLISH in one segment, QoS 1 packet id | OK | - | existing |
| 27 | VIN in a topic `fleet/1HGCM82633A004352/gps` | OK | - | existing |
| 28 | lowercase VIN in a topic `fleet/1hgcm82633a004352/auth` | **LEAK** | topic scan accepts lowercase VINs (needs >= 2 letters and >= 2 digits) | regression 7 (every cut + 17-letter lowercase decoy) |
| 29 | truncated PUBLISH, e-mail in a topic | OK | - | existing |
| 30 | VIN in path / header / JSON (upper case) | OK | - | existing |
| 31 | lowercase VIN in an HTTP header or free text | **LEAK** | not fixed (limit L3) | - |
| 32 | VIN with separators `1HGCM-82633-A004352` | **LEAK** | not fixed (limit L3) | - |
| 33 | GPS `lat`/`latitude`/`lon`/`lng`, negative, exponent, string, nested `location` | OK | `loc`, `geo`, `latlng`, ... keys added | - |
| 34 | GPS under `x`/`y`, or as a space-separated pair `"48.137154 11.576124"` | **LEAK** | not fixed (limit L4) | - |
| 35 | NMEA `$GPGGA` / `$GPRMC` / `$GNGLL` sentences | **LEAK** | `detect_nmea` (keeps whole minutes, `0` mask, strict: all digits) | rule cases (3 policies); canary |
| 36 | card numbers with spaces / dashes / `+` | OK | - | existing |
| 37 | card with `.` or `_` separators | **LEAK** | not fixed (limit L5) | - |
| 38 | e-mail with a `+tag`, upper case, `.museum` | OK | - | - |
| 39 | IBAN `iban=` / free text `DE89 3704 0044 ...` | ML / **LEAK** | `iban` key, `detect_iban` (mod-97, cut handling `PG_TERM_IBAN`) | rule case; canary |
| 40 | JWT `eyJ...` under `note` | ML (lenient: **LEAK**) | `detect_known_token` (`eyJ`) | e2e canary_ai under lenient |
| 41 | AWS `AKIA...` under `data` / in free text | **LEAK** | `detect_known_token` | rule case; canary; regression 8 |
| 42 | `ghp_` (ML), `xoxb-` (**LEAK**), `sk_live_` (ML) | partly **LEAK** | `detect_known_token` | rule case |
| 43 | PEM private key block | ML per line: lines < 16 chars **LEAK** | `detect_pem` (+ `PG_TERM_PEM`) | rule case (+ certificate decoy); canary |
| 44 | hex / base64 blobs under `note`, `data`, `x` | OK (ML / tokenish) | - | existing |
| 45 | natural language `"my password is Hunter2!"`, `"pw: X"` mid-line | **LEAK** | not fixed (limit L6) | - |
| 46 | token in a URL path `/reset/password/<token>` | **LEAK** | not fixed (limit L7) | - |
| 47 | key / value indirection `{"name":"password","value":"x"}` | **LEAK** | not fixed (limit L8) | - |
| 48 | national phone number without `+` (`0170 1234567`) in free text | **LEAK** | not fixed (limit L9) | - |
| 49 | all new forms split across 2 TCP segments at every position | - | `open_set`; e-mail cut rule skips `&key%`; IBAN cut after a group space | 10 new continuation canaries, 1,340 split positions |

## False positives (decoys)

- Decoys unchanged before and after the fixes, under every policy: timestamps (epoch and
  ISO), `speed`, `speed_kph`, `odometer`, `rpm`, `heading`, `altitude`, the UUID
  `request_id` (body and `X-Request-Id`), fault codes (`dtc`, `fault_code`), `trip_id`,
  `ETag`, query strings with ISO dates, 6-decimal floats under non-GPS keys.
- Known over-masking, left as it is (fail closed):
  - The ML masks hex digests under `sha256`, `checksum` and `firmware_hash`. Marking these
    keys as harmless would also stop masking a hex secret under them when the value is cut
    at a segment end (head left alone), so this was not done.
  - Luhn-valid 16-digit values with issuer digit 2-6 (`part_no`, `serial`, `ts_us`) are
    masked as cards (about 1 in 10 random numbers like this).
  - Pipelined request with a body that has no terminator: the masked value runs into the
    next request's method (`password=********` covers `Pipe1GET`).
  - NMEA: the magnetic variation field (`003.1,W`) is masked like a longitude.
  - A URL authority cut by the segment end right after `:` has the port digits already in
    the segment masked.
  - An `AB12C...` uppercase run at a segment end is masked as a possible IBAN head.
  - `{"name":"password"}`: the word `password` is masked as a name (R_ID).

## Remaining documented limits

- **L1**: Under a sensitive key, an object value (`"token":{"v":"x"}`) is not masked as a
  whole. Its members are classified by their own keys, and ML only sees values of 8 or more
  characters.
- **L2**: Chunked transfer encoding is not decoded. A key and value split by chunk headers
  (`password\r\n9\r\n=x`) are not paired. This needs body reassembly (non-goal).
- **L3**: Lowercase and separated VINs outside MQTT topics are left on purpose. The decoy
  test requires `zqxa2b34cd5678901` to stay unchanged.
- **L4**: GPS values under generic keys (`x`, `y`, `pos`) and space-separated pairs are
  not detected. Only comma pairs and GPS key names are.
- **L5**: Card numbers with `.` or `_` separators are not detected.
- **L6**: Secrets in natural language (`"my password is ..."`, `pw: x` in the middle of a
  line) are not detected. Tokens shorter than 16 characters are not scored by ML.
- **L7**: Path segments (`/reset/<token>`) are only scored by ML (16 or more characters).
- **L8**: Name / value indirection (`{"k":"password","v":"x"}`) is not linked.
- **L9**: Phone numbers in free text need a `+` / `%2B` prefix.
- **L10**: Double URL encoding (`%253D`) and percent-encoded `=` in form keys are not
  decoded. Only `%XX` in the key name is decoded.
- **L11**: Vendor token prefixes are a fixed list. A cut that falls inside the prefix itself
  (`AK|IA...`) sends the prefix unmasked (the secret part is still masked).
- Non-goals (not tested as leaks): TLS payloads, IPv6, MQTT 5 properties, reordered or
  overlapping TCP segments (a gap drops the continuation state).

## Score

Attack rows 1-48 (row 49 is the continuation check that covers all of them):

| | Masked (OK or ML) | Leaked |
|---|---|---|
| Before | 22 / 48 (46 %) | 26 |
| After | 38 / 48 (79 %) | 10 (all listed as limits L1-L9) |

Test status after the fixes: `make host-test` and `make sanitize-test` both end with
`ALL TEST TARGETS PASSED`. `rules-test`: 70 rule cases, 29 canaries (1,340 split
positions), all OK. `e2e`: 0 leaks under every policy. Golden: all 39 outputs match the
regenerated file.

Note: the canary counts in the `docs/VALIDATION.md` table were already out of date before
this run and were not updated.

/*
 * fuzz_rules.c  -  deterministic random-mutation fuzzer for pg_sanitize()
 *
 *   fuzz_rules [ITERATIONS] [SEED]      (default 200000 iterations, seed 1)
 *
 * A seeded corpus of realistic payloads (HTTP requests, form bodies, JSON
 * telemetry, MQTT CONNECT/PUBLISH streams, TLS records, free text) is
 * mutated (bit flips, random bytes, inserts, deletes, splices of rule
 * tokens such as "password=", "\"lat\":", "%40", "\\\"") and fed through
 * pg_sanitize() with random policies and metadata: no metadata, UDP, and
 * TCP flows on ports 80/443/1883/8080 sharing one flow table, mostly in
 * order (continuation paths) with gaps and retransmissions mixed in.
 * Every payload lives in its own exact-size heap block, so ASan catches any
 * read or write outside [0, len). After each call it asserts:
 *   - no crash, the bytes outside the payload are untouched,
 *   - the length is unchanged (in place), and
 *   - every changed byte is '*' or '0'.
 *
 * clang/libFuzzer (CI): build with -DPG_LIBFUZZER -fsanitize=fuzzer,...;
 * LLVMFuzzerTestOneInput() then replaces main().
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/pg_rules.h"

#define MAX_LEN 2048u

#ifndef PG_LIBFUZZER          /* corpus + mutator: standalone mode only    */
typedef struct {
    const char *bytes;
    uint32_t    len;          /* 0 = strlen (text entries)                  */
} seed_t;
#define TXT(s) { s, 0 }
#define BIN(s) { s, (uint32_t)sizeof(s) - 1u }

static const seed_t corpus[] = {
    TXT("POST /api/v1/login HTTP/1.1\r\nHost: 10.0.0.1:8080\r\nAuthorization: Bearer abc.def.ghi\r\n"
        "Cookie: session=abc123; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 64\r\n\r\nuser=alice&password=hunter2&email=alice%40example.com&compass=north"),
    TXT("GET /vehicles/ZQXA2B34CD5678901/status?token=tk9x8y7&lat=48.137154&lng=11.576124 HTTP/1.1\r\n"
        "X-Api-Key: k-1234567890\r\nUser-Agent: bench/1.0\r\n\r\n"),
    TXT("{\"vin\":\"ZQXA2B34CD5678901\",\"lat\":48.137154,\"lon\":-11.576124,\"speed_kph\":87.4,"
        "\"odometer_km\":123456,\"ts\":\"2026-12-11T10:15:00Z\",\"driver\":{\"name\":\"Bob\","
        "\"phone\":\"+4917012345678\",\"pin\":1234},\"coords\":[48.1371,11.5761],"
        "\"note\":\"card 4111 1111 1111 1111 \\\"quoted\\\" user=x\",\"dtc\":\"P0420\"}"),
    TXT("{\"payload\":\"{\\\"password\\\":\\\"abc\\\",\\\"lat\\\":48.137154}\",\"request_id\":"
        "\"3f2b8c1e-9a4d-4e7b-b6c2-1d5e8f0a7c39\",\"diag_blob\":\"Qm9ndXNEYXRhRm9yRnV6emluZ09ubHkxMjM0NQ\"}"),
    TXT("HTTP/1.1 200 OK\r\nSet-Cookie: sid=q1w2e3; Path=/; HttpOnly\r\nContent-Type: application/json\r\n"
        "\r\n{\"access_token\":\"tok-55\",\"refresh_token\":\"r-66\",\"email\":\"ann@example.org\"}"),
    TXT("--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b--\r\n"),
    TXT("status: ok\npassword: hunter2\ncontact carol.tester@example.com +49 170 1234567 at 48.137154, 11.576124"),
    TXT("a=1&b=2&cvv=123&card_number=4111111111111111&x_db_password=zz&user[password]=q"),
    /* HTML form attributes, +49 phone in free text, unknown-key token */
    TXT("<form><input id=\"password\" name=\"password\" type=\"password\" value=\"Secret123\" "
        "placeholder=\"Pw\"><input name=\"email\" value=\"a@example.com\"></form>"),
    TXT("{\"note\":\"call +4915114889621 after 6pm\",\"bk\":\"O3NU4/x7QLcjQxduzKJDShTRkmG39ZldwW\"}"),
    /* MQTT CONNECT with will, username, password */
    BIN("\x10\x47\x00\x04MQTT\x04\xc6\x00\x3c\x00\x0c" "veh-ZQX-0042\x00\x05" "fleet\x00\x0b"
        "password=pw\x00\x0a" "driver.bob\x00\x0d" "Mq7tPassw0rdX"),
    /* PUBLISH QoS 1 + PINGREQ + DISCONNECT */
    BIN("\x32\x42\x00\x21" "fleet/ZQXA2B34CD5678901/telemetry\x12\x34{\"lat\":48.137154,\"pwd\":\"x1\"}"
        "\xc0\x00\xe0\x00"),
    /* SUBSCRIBE + UNSUBSCRIBE */
    BIN("\x82\x0a\x00\x01\x00\x05" "fleet\x01\xa2\x08\x00\x02\x00\x04" "abcd"),
    /* TLS handshake start, TLS application data */
    BIN("\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" "0123456789abcdef0123456789abcdef"),
    BIN("\x17\x03\x03\x00\x10" "ciphertextbytes!"),
};

static const char *const dict[] = {
    "password=", "pwd=", "\"password\":\"", "\"token\": \"", "\"lat\":", "\"pin\":", "lat=",
    "Authorization: ", "Cookie: ", "\r\n", "\r\n\r\n", "%40", "@", "%4", "%", "+49", "4111 ",
    "1111", "ZQX", "A2B34CD5678901", "\\\"", "\\", "\"", "{", "}", "[", "]", ":", ",", "=",
    "&", ";", " ", "48.137154", ",11.5", "-", ".", "\x30", "\x10", "\x00\x04MQTT", "\xff",
    "\x80\x80\x80", "\x16\x03\x01", "name=\"", "--", "%2B", "e5", "0000",
};

/* xorshift64*: deterministic, no global state */
static uint64_t next_rand(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ull;
}

static uint32_t rnd(uint64_t *state, uint32_t bound)
{
    return bound ? (uint32_t)(next_rand(state) % bound) : 0;
}

static uint32_t entry_len(size_t index)
{
    return corpus[index].len ? corpus[index].len : (uint32_t)strlen(corpus[index].bytes);
}

#endif /* !PG_LIBFUZZER */

static void dummy_ai(void *user, const uint8_t *key, uint32_t key_len, uint32_t value_len,
                     double score, int masked)
{
    (void)key;
    (void)key_len;
    (void)value_len;
    (void)masked;
    if (score < 0.0 || score > 1.0) {
        (*(int *)user)++;
    }
}

/* One checked pg_sanitize call on an exact-size heap copy. Returns 0 = ok. */
static int run_one(pg_rules_ctx_t *ctx, const pg_pkt_meta_t *meta, const uint8_t *data,
                   uint32_t len)
{
    uint8_t *buf = malloc(len ? len : 1);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, data, len);
    pg_result_t res = pg_sanitize(ctx, meta, buf, len);
    int bad = 0;
    for (uint32_t i = 0; i < len; i++) {
        if (buf[i] != data[i] && buf[i] != '*' && buf[i] != '0') {
            bad = 1;
            break;
        }
    }
    if (res.proto >= PG_PROTO_COUNT || res.ai_catches > res.masked_fields) {
        bad = 1;
    }
    free(buf);
    return bad;
}

#ifdef PG_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static pg_flow_table_t *flows;
    static uint32_t seq[4];
    if (flows == NULL) {
        flows = pg_flow_table_create();
    }
    if (size < 2 || size > 65535) {
        return 0;
    }
    pg_policy_t policy;
    pg_policy_get((pg_policy_id_t)(data[0] % 3), &policy);
    pg_counts_t counts;
    memset(&counts, 0, sizeof(counts));
    int ai_bad = 0;
    pg_rules_ctx_t ctx = { &policy, &counts, flows, NULL, dummy_ai, &ai_bad };
    static const uint16_t ports[] = { 80, 443, 1883, 8080 };
    pg_pkt_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    uint8_t sel = data[1];
    uint32_t flow = (sel >> 4) & 3u;
    meta.l4_proto = (sel & 8u) ? 17 : 6;
    meta.src_port = (uint16_t)(30000 + flow);
    meta.dst_port = ports[sel & 3u];
    meta.tcp_seq = (sel & 4u) ? seq[flow] : seq[flow] + 7u;
    meta.tcp_flags = 0x18;
    uint32_t len = (uint32_t)(size - 2);
    seq[flow] = meta.tcp_seq + len;
    if (run_one(&ctx, (sel & 0xC0u) == 0xC0u ? NULL : &meta, data + 2, len) || ai_bad) {
        abort();
    }
    return 0;
}
#else
int main(int argc, char **argv)
{
    unsigned long iterations = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000ul;
    uint64_t state = argc > 2 ? strtoull(argv[2], NULL, 10) : 1ull;
    if (state == 0) {
        state = 1;
    }
    pg_flow_table_t *flows = pg_flow_table_create();
    if (flows == NULL) {
        fprintf(stderr, "[rules-fuzz] cannot allocate flow table\n");
        return 2;
    }
    size_t ncorpus = sizeof(corpus) / sizeof(corpus[0]);
    size_t ndict = sizeof(dict) / sizeof(dict[0]);
    static const uint16_t ports[] = { 80, 443, 1883, 8080 };
    uint32_t seq[8] = { 0 };
    uint8_t data[MAX_LEN];
    unsigned long failures = 0, wipes = 0, masked = 0;
    int ai_bad = 0;

    for (unsigned long it = 0; it < iterations; it++) {
        /* 1. start from a corpus entry, random bytes, or a mix */
        uint32_t len;
        uint32_t pick = rnd(&state, 10);
        if (pick < 8) {
            size_t index = rnd(&state, (uint32_t)ncorpus);
            len = entry_len(index);
            memcpy(data, corpus[index].bytes, len);
        } else {
            len = rnd(&state, 300) + 1;
            for (uint32_t i = 0; i < len; i++) {
                data[i] = (uint8_t)(pick == 8 ? rnd(&state, 256) : 0x20 + rnd(&state, 95));
            }
        }
        /* 2. mutate */
        uint32_t rounds = rnd(&state, 8);
        for (uint32_t r = 0; r < rounds && len > 0; r++) {
            uint32_t pos = rnd(&state, len);
            switch (rnd(&state, 6)) {
            case 0:
                data[pos] ^= (uint8_t)(1u << rnd(&state, 8));
                break;
            case 1:
                data[pos] = (uint8_t)rnd(&state, 256);
                break;
            case 2: {                                   /* delete a run       */
                uint32_t cut = rnd(&state, 16) + 1;
                if (pos + cut > len) {
                    cut = len - pos;
                }
                memmove(data + pos, data + pos + cut, len - pos - cut);
                len -= cut;
                break;
            }
            case 3: {                                   /* splice a token     */
                const char *tok = dict[rnd(&state, (uint32_t)ndict)];
                uint32_t tl = (uint32_t)strlen(tok);
                if (tl == 0) {
                    tl = 1;                             /* "\x00..." entries  */
                }
                if (len + tl <= MAX_LEN) {
                    memmove(data + pos + tl, data + pos, len - pos);
                    memcpy(data + pos, tok, tl);
                    len += tl;
                }
                break;
            }
            case 4: {                                   /* duplicate a chunk  */
                uint32_t chunk = rnd(&state, 64) + 1;
                if (pos + chunk > len) {
                    chunk = len - pos;
                }
                if (len + chunk <= MAX_LEN) {
                    memmove(data + pos + chunk, data + pos, len - pos);
                    len += chunk;
                }
                break;
            }
            default:                                    /* truncate           */
                len = pos + 1;
                break;
            }
        }
        if (len == 0) {
            continue;
        }
        /* 3. random policy and metadata */
        pg_policy_t policy;
        pg_policy_get((pg_policy_id_t)rnd(&state, 3), &policy);
        if (rnd(&state, 4) == 0) {
            policy.ml_mode = PG_ML_FLAG_ONLY;
        }
        pg_counts_t counts;
        memset(&counts, 0, sizeof(counts));
        pg_rules_ctx_t ctx = { &policy, &counts, rnd(&state, 8) ? flows : NULL, NULL,
                               dummy_ai, &ai_bad };
        pg_pkt_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        const pg_pkt_meta_t *mp = &meta;
        uint32_t kind = rnd(&state, 10);
        if (kind == 0) {
            mp = NULL;
        } else if (kind == 1) {
            meta.l4_proto = 17;
            meta.dst_port = 5555;
        } else {
            uint32_t flow = rnd(&state, 8);
            meta.l4_proto = 6;
            meta.src_ip[0] = 10;
            meta.dst_ip[0] = 10;
            meta.src_port = (uint16_t)(40000 + flow);
            meta.dst_port = ports[flow & 3u];
            uint32_t how = rnd(&state, 20);
            meta.tcp_seq = how < 16 ? seq[flow] : how < 18 ? seq[flow] - rnd(&state, 100) - 1
                                                            : seq[flow] + rnd(&state, 100) + 1;
            meta.tcp_flags = (uint8_t)(how == 19 ? 0x19 : how == 0 ? 0x02 : 0x18);
            if (how < 16 || how >= 18) {
                seq[flow] = meta.tcp_seq + len;
            }
        }
        if (run_one(&ctx, mp, data, len)) {
            if (failures < 5) {
                fprintf(stderr, "[rules-fuzz] iteration %lu: invalid change (len %u)\n", it, len);
            }
            failures++;
        }
        for (int t = 0; t < PG_MASK_COUNT; t++) {
            masked += counts.masked[t];
        }
        wipes += counts.decode_errors + counts.tls_dropped;
    }
    pg_flow_table_destroy(flows);
    if (ai_bad) {
        failures++;
        fprintf(stderr, "[rules-fuzz] ML score outside [0,1]\n");
    }
    printf("[rules-fuzz] %lu iterations: %lu fields masked, %lu wipes, %lu failures %s\n",
           iterations, masked, wipes, failures, failures ? "FAIL" : "OK");
    if (failures == 0) {
        printf("[rules-fuzz] ALL CHECKS PASSED\n");
    }
    return failures ? 1 : 0;
}
#endif

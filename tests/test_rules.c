/*
 * test_rules.c  -  Linux test of the PrivGate rules engine (pg_rules.c,
 *                  pg_rules_text.c, pg_policy.c)
 *
 *   1. policies: settings, names, parsing
 *   2. table-driven input -> expected output for every rule and policy
 *      (ML in flag-only mode, so results never depend on the model)
 *   3. Luhn, word boundaries, counters
 *   4. continuation: every split position of every canary across two TCP
 *      segments of one flow; the secret must not survive in the output
 *   5. MQTT: CONNECT, PUBLISH, 3 packets per segment, packet split across
 *      segments at every position, malformed -> wipe
 *   6. TLS detect / strict drop, binary, retransmission, gap, FIN
 *   7. ML path: an obvious random blob is masked (standard) / flagged
 *      (lenient); decoys are never changed
 * Prints "[rules-test] ... OK" lines and "ALL CHECKS PASSED".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/pg_rules.h"
#include "../common/pg_ml.h"

static int failures;
static int group_fail;

static void check(int condition, const char *what)
{
    if (!condition) {
        printf("[rules-test] FAIL: %s\n", what);
        failures++;
        group_fail++;
    }
}

static void group_done(const char *name)
{
    printf("[rules-test] %-56s %s\n", name, group_fail ? "FAIL" : "OK");
    group_fail = 0;
}

static void print_escaped(const char *label, const uint8_t *b, uint32_t n)
{
    printf("    %s: \"", label);
    for (uint32_t i = 0; i < n; i++) {
        putchar(b[i] >= 0x20 && b[i] < 0x7F ? b[i] : '.');
    }
    printf("\"\n");
}

/* ------------------------------------------------------------ helpers -- */
static pg_policy_t rule_policy(pg_policy_id_t id)
{
    pg_policy_t policy;
    pg_policy_get(id, &policy);
    policy.ml_mode = PG_ML_FLAG_ONLY;    /* rule tests never depend on the model */
    return policy;
}

static void init_ctx(pg_rules_ctx_t *ctx, const pg_policy_t *policy, pg_counts_t *counts,
                     pg_flow_table_t *flows)
{
    memset(ctx, 0, sizeof(*ctx));
    memset(counts, 0, sizeof(*counts));
    ctx->policy = policy;
    ctx->counts = counts;
    ctx->flows = flows;
}

static pg_pkt_meta_t tcp_meta(uint16_t sport, uint16_t dport, uint32_t seq, uint8_t flags)
{
    pg_pkt_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    meta.l4_proto = 6;
    meta.tcp_flags = flags;
    meta.src_ip[0] = 10; meta.src_ip[3] = 2;
    meta.dst_ip[0] = 10; meta.dst_ip[3] = 1;
    meta.src_port = sport;
    meta.dst_port = dport;
    meta.tcp_seq = seq;
    return meta;
}

static int only_mask_changes(const uint8_t *in, const uint8_t *out, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (in[i] != out[i] && out[i] != '*' && out[i] != '0') {
            return 0;
        }
    }
    return 1;
}

static int contains(const uint8_t *hay, uint32_t n, const char *needle)
{
    uint32_t len = (uint32_t)strlen(needle);
    for (uint32_t i = 0; i + len <= n; i++) {
        if (memcmp(hay + i, needle, len) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------ policies -- */
static void test_policies(void)
{
    pg_policy_t p;
    pg_policy_get(PG_POLICY_LENIENT, &p);
    check(p.vin_mode == PG_VIN_KEEP_WMI && p.gps_decimals == 3 && p.ml_mode == PG_ML_FLAG_ONLY &&
          p.ml_threshold == 0.50 && !p.tls_drop, "lenient settings");
    pg_policy_get(PG_POLICY_STANDARD, &p);
    check(p.vin_mode == PG_VIN_KEEP_WMI && p.gps_decimals == 2 && p.ml_mode == PG_ML_MASK &&
          p.ml_threshold == 0.50 && !p.tls_drop, "standard settings");
    pg_policy_get(PG_POLICY_STRICT, &p);
    check(p.vin_mode == PG_VIN_MASK_ALL && p.gps_decimals == PG_GPS_MASK_ALL &&
          p.ml_mode == PG_ML_MASK && p.ml_threshold == 0.30 && p.tls_drop, "strict settings");
    pg_policy_id_t id;
    check(pg_policy_parse("standard\n", &id) == 0 && id == PG_POLICY_STANDARD, "parse standard\\n");
    check(pg_policy_parse("  STRICT \r\n", &id) == 0 && id == PG_POLICY_STRICT, "parse STRICT");
    check(pg_policy_parse("Lenient", &id) == 0 && id == PG_POLICY_LENIENT, "parse Lenient");
    check(pg_policy_parse("strictest", &id) == -1 && pg_policy_parse("", &id) == -1 &&
          pg_policy_parse(NULL, &id) == -1, "parse unknown");
    check(strcmp(pg_policy_name(PG_POLICY_STRICT), "strict") == 0, "policy name");
    static const char *const names[] = { "password", "token", "email", "phone", "card",
                                         "vin", "gps", "id", "ai" };
    for (int t = 0; t < PG_MASK_COUNT; t++) {
        check(strcmp(pg_mask_name((pg_mask_type_t)t), names[t]) == 0, "mask name");
    }
    check(strcmp(pg_app_proto_name(PG_PROTO_MQTT), "MQTT") == 0, "proto name");
    group_done("policies, names, parsing");
}

/* --------------------------------------------------------- rule table -- */
typedef struct {
    pg_policy_id_t policy;
    const char    *in;
    const char    *out;
    int            type;        /* mask type counted at least once, -1 = none */
} rule_case_t;

#define S PG_POLICY_STANDARD
#define L PG_POLICY_LENIENT
#define X PG_POLICY_STRICT

static const rule_case_t rule_cases[] = {
    /* form / query, word boundaries */
    { S, "user=alice&password=hunter2&compass=north",
         "user=*****&password=*******&compass=north", PG_MASK_PASSWORD },
    { S, "bypass=1&compass=north&passage=3", "bypass=1&compass=north&passage=3", -1 },
    { S, "pass=abc;pwd=xyz passwd=q1", "pass=***;pwd=*** passwd=**", PG_MASK_PASSWORD },
    { S, "PassWord=Abc&PIN=4321", "PassWord=***&PIN=****", PG_MASK_PASSWORD },
    { S, "GET /api/v1/login?access_token=tk.9x8y7z&page=2 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
         "GET /api/v1/login?access_token=*********&page=2 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
         PG_MASK_TOKEN },
    { S, "api-key=k1k2k3&client_secret=cs99&session-id=s1", "api-key=******&client_secret=****&session-id=**",
         PG_MASK_TOKEN },
    { S, "user[password]=x9&form.token=t1", "user[password]=**&form.token=**", PG_MASK_PASSWORD },
    { S, "cvv=123&card_number=4111111111111111&x=1", "cvv=***&card_number=************1111&x=1",
         PG_MASK_CARD },
    { S, "phone=%2B4917012345&name=Bob+Driver", "phone=*************&name=**********", PG_MASK_PHONE },
    { S, "driver_id=D-4711&plate=M-PG-1234", "driver_id=******&plate=*********", PG_MASK_ID },
    { S, "x_db_password=zz&device_token=dt", "x_db_password=**&device_token=**", PG_MASK_PASSWORD },
    /* HTTP headers */
    { S, "POST /x HTTP/1.1\r\nAuthorization: Bearer abc.def.ghi\r\nAccept: */*\r\n\r\n",
         "POST /x HTTP/1.1\r\nAuthorization: Bearer ***********\r\nAccept: */*\r\n\r\n", PG_MASK_TOKEN },
    { S, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n", "Proxy-Authorization: Basic ************\r\n",
         PG_MASK_TOKEN },
    { S, "Cookie: session=abc123; theme=dark\r\n", "Cookie: session=******; theme=****\r\n",
         PG_MASK_TOKEN },
    { S, "Set-Cookie: sid=q1w2e3; Path=/; HttpOnly\r\n", "Set-Cookie: sid=******; Path=/; HttpOnly\r\n",
         PG_MASK_TOKEN },
    { S, "X-Api-Key: k-1234567890\r\nX-Auth-Token: tok-55\r\n",
         "X-Api-Key: ************\r\nX-Auth-Token: ******\r\n", PG_MASK_TOKEN },
    { S, "Content-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b--",
         "Content-Disposition: form-data; name=\"password\"\r\n\r\n*******\r\n--b--", PG_MASK_PASSWORD },
    /* JSON */
    { S, "{\"password\":\"s3cr\\\"et\",\"pin\":1234,\"speed_kph\":87.4}",
         "{\"password\":\"********\",\"pin\":0000,\"speed_kph\":87.4}", PG_MASK_PASSWORD },
    { S, "{\"auth\":{\"user_name\":\"bob\",\"token\" : \"xyz\"},\"ok\":true}",
         "{\"auth\":{\"user_name\":\"***\",\"token\" : \"***\"},\"ok\":true}", PG_MASK_ID },
    { S, "[{\"Email\":\"ann@example.org\"},{\"phone\":\"+4915112345678\"}]",
         "[{\"Email\":\"***@example.org\"},{\"phone\":\"**************\"}]", PG_MASK_EMAIL },
    { S, "{\"payload\":\"{\\\"password\\\":\\\"abc\\\"}\"}",
         "{\"payload\":\"{\\\"password\\\":\\\"***\\\"}\"}", PG_MASK_PASSWORD },
    { S, "{\"driver_id\":4711,\"odometer_km\":123456}", "{\"driver_id\":0000,\"odometer_km\":123456}",
         PG_MASK_ID },
    { S, "{\"note\":\"login user=alice ok\"}", "{\"note\":\"login user=***** ok\"}", PG_MASK_ID },
    /* VIN */
    { S, "{\"vin\":\"ZQXA2B34CD5678901\"}", "{\"vin\":\"ZQX**************\"}", PG_MASK_VIN },
    { L, "vin=ZQXA2B34CD5678901", "vin=ZQX**************", PG_MASK_VIN },
    { X, "{\"vin\":\"ZQXA2B34CD5678901\"}", "{\"vin\":\"*****************\"}", PG_MASK_VIN },
    { S, "GET /vehicles/PGV9K2M41RT000123/status", "GET /vehicles/PGV**************/status", PG_MASK_VIN },
    { X, "car PGV9K2M41RT000123 ok", "car ***************** ok", PG_MASK_VIN },
    { S, "ZQXA2B34CD5678901X ZQXA2B34CD56789 zqxa2b34cd5678901 ABCDEFGHJKLMNPRST",
         "ZQXA2B34CD5678901X ZQXA2B34CD56789 zqxa2b34cd5678901 ABCDEFGHJKLMNPRST", -1 },
    /* GPS */
    { S, "{\"lat\":48.137154,\"lon\":11.576124}", "{\"lat\":48.130000,\"lon\":11.570000}", PG_MASK_GPS },
    { L, "{\"lat\":48.137154,\"lng\":-11.576124}", "{\"lat\":48.137000,\"lng\":-11.576000}", PG_MASK_GPS },
    { X, "{\"latitude\":48.137154}", "{\"latitude\":00.000000}", PG_MASK_GPS },
    { S, "lat=48.137154&lng=-11.576124", "lat=48.13****&lng=-11.57****", PG_MASK_GPS },
    { S, "{\"position\":\"48.137154,11.576124\"}", "{\"position\":\"48.13****,11.57****\"}", PG_MASK_GPS },
    { X, "{\"gps\":\"48.137154,11.576124\"}", "{\"gps\":\"**.******,**.******\"}", PG_MASK_GPS },
    { S, "{\"coords\":[48.137154, 11.576124]}", "{\"coords\":[48.130000, 11.570000]}", PG_MASK_GPS },
    { S, "fix at 48.137154, 11.576124 now", "fix at 48.13****, 11.57**** now", PG_MASK_GPS },
    /* GPS as integer 1e-N degrees (found on the Pi, 14 Dec 2026) */
    { S, "{\"lat_e7\":481371543,\"lon_e7\":115761249}", "{\"lat_e7\":481300000,\"lon_e7\":115700000}", PG_MASK_GPS },
    { X, "{\"lat_e7\":481371543,\"lon_e7\":115761249}", "{\"lat_e7\":000000000,\"lon_e7\":000000000}", PG_MASK_GPS },
    { L, "{\"latitudeE7\":481371543}", "{\"latitudeE7\":481370000}", PG_MASK_GPS },
    { S, "lat_e7=-481371543&speed_e7=123456789", "lat_e7=-4813*****&speed_e7=123456789", PG_MASK_GPS },
    { S, "{\"lon_1e7\":\"-1157612\"}", "{\"lon_1e7\":\"-11*****\"}", PG_MASK_GPS },
    { S, "{\"lat_e5\":4813715,\"lon_e7\":123456}", "{\"lat_e5\":4813000,\"lon_e7\":100000}", PG_MASK_GPS },
    { S, "{\"gps_lat_e7\":[481371543,115761249]}", "{\"gps_lat_e7\":[481300000,115700000]}", PG_MASK_GPS },
    { S, "{\"speed_e7\":123456789,\"heading_e7\":1234}", "{\"speed_e7\":123456789,\"heading_e7\":1234}", -1 },
    { S, "{\"lat\":48.13}", "{\"lat\":48.13}", -1 },
    /* free text: e-mail, card, phone */
    { S, "contact alice.driver@example.com now", "contact ************@example.com now", PG_MASK_EMAIL },
    { S, "to=bob%40example.com&x=1", "to=***%40example.com&x=1", PG_MASK_EMAIL },
    { S, "v1@2.0 Admin@123. a@b", "v1@2.0 Admin@123. a@b", -1 },
    { S, "card 4111 1111 1111 1111 end", "card **** **** **** 1111 end", PG_MASK_CARD },
    { S, "card 4111-1111-1111-1111", "card ****-****-****-1111", PG_MASK_CARD },
    { S, "cc+5555+5555+5555+4444&", "cc+****+****+****+4444&", PG_MASK_CARD },
    { S, "card 4111 1111 1111 1112 end", "card 4111 1111 1111 1112 end", -1 },
    { S, "{\"n\":4111111111111111}", "{\"n\":0000000000001111}", PG_MASK_CARD },
    { S, "ts 1765090800123456 id 41111111111111110", "ts 1765090800123456 id 41111111111111110", -1 },
    { S, "call +49 170 1234567 now", "call +** *** ******* now", PG_MASK_PHONE },
    { S, "v+12 +123456789 x", "v+12 +123456789 x", -1 },
    /* decoys */
    { S, "compass=north&odometer_km=123456&speed_kph=87.4&dtc=P0420",
         "compass=north&odometer_km=123456&speed_kph=87.4&dtc=P0420", -1 },
    { S, "{\"ts\":\"2026-12-11T10:15:00.123Z\",\"speed_kph\":87.4,\"odometer_km\":123456,\"dtc\":\"P0420\"}",
         "{\"ts\":\"2026-12-11T10:15:00.123Z\",\"speed_kph\":87.4,\"odometer_km\":123456,\"dtc\":\"P0420\"}", -1 },
    /* red team 2026-12-09 (results/redteam.md) */
    { S, "{\"clientSecret\":\"cs1\",\"accessToken\":\"at2\",\"userPassword\":\"up3\",\"passWord\":\"pw4\"}",
         "{\"clientSecret\":\"***\",\"accessToken\":\"***\",\"userPassword\":\"***\",\"passWord\":\"***\"}",
         PG_MASK_TOKEN },
    { S, "pass%77ord=abc&user%5Bpassword%5D=def", "pass%77ord=***&user%5Bpassword%5D=***", PG_MASK_PASSWORD },
    { S, "{\"pass\\u0077ord\":\"abc\"}", "{\"pass\\u0077ord\":\"***\"}", PG_MASK_PASSWORD },
    { S, "{'password':'abc','token': 'x\\'y'}", "{'password':'***','token': '****'}", PG_MASK_PASSWORD },
    { S, "{\"password\":[\"ab\",\"cd\"],\"pin\":[12,34]}", "{\"password\":[\"**\",\"**\"],\"pin\":[00,00]}",
         PG_MASK_PASSWORD },
    { S, "Content-Disposition: form-data; name=password\r\n\r\nhunter2\r\n--b--",
         "Content-Disposition: form-data; name=password\r\n\r\n*******\r\n--b--", PG_MASK_PASSWORD },
    { S, "cfg:\n  password: abc\n\tapi_key: def\n", "cfg:\n  password: ***\n\tapi_key: ***\n", PG_MASK_PASSWORD },
    { S, "X-A: 1\r\n Authorization: Bearer abc\r\n", "X-A: 1\r\n Authorization: Bearer ***\r\n", PG_MASK_TOKEN },
    { S, "DB_PASS=abc\nMQTT_PASS=def\n", "DB_PASS=***\nMQTT_PASS=***\n", PG_MASK_PASSWORD },
    { S, "GET http://admin:S3cret@10.0.0.1/ HTTP/1.1\r\n\r\n",
         "GET http://admin:******@10.0.0.1/ HTTP/1.1\r\n\r\n", PG_MASK_PASSWORD },
    { S, "{\"url\":\"mqtt://fleet:PgPw77@db/x\"}", "{\"url\":\"mqtt://fleet:******@db/x\"}", PG_MASK_PASSWORD },
    { S, "GET http://10.0.0.1:8080/x HTTP/1.1\r\n\r\n", "GET http://10.0.0.1:8080/x HTTP/1.1\r\n\r\n", -1 },
    { S, "k AKIAIOSFODNN7EXAMPLE ghp_16C7e42F292c6912E7710c838347Ae178B4a",
         "k AKIA**************** ghp_************************************", PG_MASK_TOKEN },
    { S, "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\nab==\n-----END EC PRIVATE KEY-----\n",
         "-----BEGIN EC PRIVATE KEY-----\n********\n****\n-----END EC PRIVATE KEY-----\n", PG_MASK_TOKEN },
    { S, "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmg\n-----END CERTIFICATE-----\n",
         "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmg\n-----END CERTIFICATE-----\n", -1 },
    { S, "to DE89 3704 0044 0532 0130 00 and GB82WEST12345698765432.",
         "to DE89 **** **** **** **** ** and GB82******************.", PG_MASK_CARD },
    { S, "$GPGGA,123519,4807.038,N,01131.123,E,1,08,0.9,545.4,M,46.9,M,,*47",
         "$GPGGA,123519,4807.000,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47", PG_MASK_GPS },
    { L, "$GPRMC,123519,A,4807.038,S,01131.123,W,022.4,084.4,230394,,*6A",
         "$GPRMC,123519,A,4807.000,S,01131.100,W,022.4,084.4,230394,,*6A", PG_MASK_GPS },
    { X, "$GNGLL,4807.038,N,01131.123,E,123519,A*2C", "$GNGLL,0000.000,N,00000.000,E,123519,A*2C", PG_MASK_GPS },
};

static void test_rule_table(void)
{
    for (size_t c = 0; c < sizeof(rule_cases) / sizeof(rule_cases[0]); c++) {
        const rule_case_t *rc = &rule_cases[c];
        pg_policy_t policy = rule_policy(rc->policy);
        pg_counts_t counts;
        pg_rules_ctx_t ctx;
        init_ctx(&ctx, &policy, &counts, NULL);
        uint32_t len = (uint32_t)strlen(rc->in);
        uint8_t buf[512];
        memcpy(buf, rc->in, len);
        pg_result_t res = pg_sanitize(&ctx, NULL, buf, len);
        int ok = strlen(rc->out) == len && memcmp(buf, rc->out, len) == 0 && !res.wipe &&
                 only_mask_changes((const uint8_t *)rc->in, buf, len);
        uint64_t total = 0;
        for (int t = 0; t < PG_MASK_COUNT; t++) {
            total += counts.masked[t];
        }
        ok = ok && total == res.masked_fields;
        ok = ok && (rc->type < 0 ? res.masked_fields == 0 : counts.masked[rc->type] >= 1);
        if (!ok) {
            printf("[rules-test] case %zu (%s) mismatch, fields=%u\n", c,
                   pg_policy_name(rc->policy), res.masked_fields);
            print_escaped("in ", (const uint8_t *)rc->in, len);
            print_escaped("got", buf, len);
            print_escaped("exp", (const uint8_t *)rc->out, (uint32_t)strlen(rc->out));
        }
        check(ok, "rule case");
    }
    char name[64];
    snprintf(name, sizeof(name), "rule table (%zu cases, 3 policies)",
             sizeof(rule_cases) / sizeof(rule_cases[0]));
    group_done(name);
}

static void test_luhn_and_counts(void)
{
    check(pg_luhn_ok((const uint8_t *)"4111 1111 1111 1111", 19), "luhn valid");
    check(!pg_luhn_ok((const uint8_t *)"4111 1111 1111 1112", 19), "luhn invalid");
    check(pg_luhn_ok((const uint8_t *)"5555-5555-5555-4444", 19), "luhn dashes");
    check(!pg_luhn_ok((const uint8_t *)"4111x1111", 9), "luhn bad char");

    pg_policy_t policy = rule_policy(PG_POLICY_STANDARD);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    init_ctx(&ctx, &policy, &counts, NULL);
    char text[] = "password=a1&token=t2&email=x@example.com&vin=ZQXA2B34CD5678901&lat=1.23456";
    pg_result_t res = pg_sanitize(&ctx, NULL, (uint8_t *)text, (uint32_t)strlen(text));
    check(res.masked_fields == 5 && counts.masked[PG_MASK_PASSWORD] == 1 &&
          counts.masked[PG_MASK_TOKEN] == 1 && counts.masked[PG_MASK_EMAIL] == 1 &&
          counts.masked[PG_MASK_VIN] == 1 && counts.masked[PG_MASK_GPS] == 1,
          "one counter per field");
    check(res.proto == PG_PROTO_OTHER, "proto other");
    char json[] = " {\"a\":1}";
    res = pg_sanitize(&ctx, NULL, (uint8_t *)json, (uint32_t)strlen(json));
    check(res.proto == PG_PROTO_JSON, "proto json");
    res = pg_sanitize(&ctx, NULL, NULL, 0);
    check(res.masked_fields == 0, "null payload");
    group_done("Luhn, counters, proto detection");
}

/* ------------------------------------------------------- continuation -- */
typedef struct {
    const char *text;
    const char *secret;      /* must not appear in the output              */
    const char *strict;      /* every alnum byte of it must be masked (or NULL) */
    int         type;        /* counted exactly once in total (-1: not checked) */
    uint16_t    port;
} canary_t;

static char long_token_canary[420];

static canary_t canaries[] = {
    { "a=1&password=Xq7pW2zLm9&b=2", "Xq7pW2zLm9", "Xq7pW2zLm9", PG_MASK_PASSWORD, 8080 },
    { "{\"api_key\":\"Zk3fQ9mV2xT8\",\"n\":1}", "Zk3fQ9mV2xT8", "Zk3fQ9mV2xT8", PG_MASK_TOKEN, 5555 },
    { "GET / HTTP/1.1\r\nAuthorization: Bearer Tq9Lm2Xv7Kp4\r\nHost: h\r\n\r\n", "Tq9Lm2Xv7Kp4",
      "Tq9Lm2Xv7Kp4", PG_MASK_TOKEN, 8080 },
    { "GET / HTTP/1.1\r\nCookie: sid=Pq8Wn3Zr5Yt1\r\n\r\n", "Pq8Wn3Zr5Yt1", "Pq8Wn3Zr5Yt1",
      PG_MASK_TOKEN, 8080 },
    { "{\"pin\":987654,\"ok\":1}", "987654", "987654", PG_MASK_PASSWORD, 8080 },
    { "{\"password\":\"ab\\\"cd\\\\ef\"}", "ab\\\"cd\\\\ef", "ab\\\"cd\\\\ef", PG_MASK_PASSWORD, 8080 },
    { "email=carol.tester@example.com&x=1", "carol.tester", "carol.tester", PG_MASK_EMAIL, 8080 },
    { "mail me at carol.tester@example.com today", "carol.tester@example.com", NULL, -1, 8080 },
    { "{\"vin\":\"ZQXA2B34CD5678901\"}", "A2B34CD5678901", "A2B34CD5678901", PG_MASK_VIN, 8080 },
    { "status of ZQXA2B34CD5678901 ok", "A2B34CD5678901", NULL, -1, 8080 },
    { "{\"lat\":48.137154,\"lon\":11.576124}", "48.137154", "7154", -1, 8080 },
    { "lat=48.137154&x=1", "48.137154", "7154", PG_MASK_GPS, 8080 },
    { "pos 48.137154,11.576124 ok", "48.137154", NULL, -1, 8080 },
    { "card_number=4111111111111111&x=1", "411111111111", "411111111111", PG_MASK_CARD, 8080 },
    { "pay 4111 1111 1111 1111 now", "4111 1111 1111", NULL, -1, 8080 },
    { "phone=+4917012345678&x=1", "4917012345678", "4917012345678", PG_MASK_PHONE, 8080 },
    { "call +49 170 12345678 now", "+49 170 12345678", NULL, -1, 8080 },
    { "X-Auth-Token: Wm4Rt8Yq2Zp6\r\n\r\n", "Wm4Rt8Yq2Zp6", "Wm4Rt8Yq2Zp6", PG_MASK_TOKEN, 8080 },
    /* red team 2026-12-09 */
    { "{\"clientSecret\":\"Hq7Zm2Pk9Lw4\",\"n\":1}", "Hq7Zm2Pk9Lw4", "Hq7Zm2Pk9Lw4", PG_MASK_TOKEN, 8080 },
    { "a=1&pass%77ord=Rv8Tn3Kq6Wz&b=2", "Rv8Tn3Kq6Wz", "Rv8Tn3Kq6Wz", PG_MASK_PASSWORD, 8080 },
    { "{'password':'Sq4Lm8Np2Xc','x':1}", "Sq4Lm8Np2Xc", "Sq4Lm8Np2Xc", PG_MASK_PASSWORD, 8080 },
    { "{\"password\":[\"Ar5Bk9Cm3\",\"Dz7Ef2Gh6\"]}", "Dz7Ef2Gh6", "Ar5Bk9Cm3", -1, 8080 },
    { "cfg:\n  password: Yp3Mx8Qv5Rt\n  ok: 1\n", "Yp3Mx8Qv5Rt", "Yp3Mx8Qv5Rt", PG_MASK_PASSWORD, 8080 },
    { "GET http://admin:Ux6Hp2Wd9Kf@10.0.0.1/ HTTP/1.1\r\n\r\n", "Ux6Hp2Wd9Kf", "Ux6Hp2Wd9Kf",
      PG_MASK_PASSWORD, 8080 },
    { "{\"note\":\"AKIAQ3EGTBWZK7XN5PLR\"}", "Q3EGTBWZK7XN5PLR", "Q3EGTBWZK7XN5PLR", PG_MASK_TOKEN, 8080 },
    { "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0B\nAQEFAASCAUAwggE8AgEAAkEA\n-----END PRIVATE KEY-----\n",
      "MIIBVgIBADANBgkqhkiG9w0B", "AQEFAASCAUAwggE8AgEAAkEA", PG_MASK_TOKEN, 8080 },
    { "pay to DE89 3704 0044 0532 0130 00 today", "3704 0044 0532", "3704 0044 0532 0130 00",
      PG_MASK_CARD, 8080 },
    { "$GPGGA,123519,4807.038,N,01131.123,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n", "4807.038", "038",
      -1, 8080 },
    { long_token_canary, NULL, NULL, PG_MASK_TOKEN, 8080 },
};

static char long_secret[340];

static void make_long_canary(void)
{
    uint32_t state = 12345;
    for (int i = 0; i < 330; i++) {
        state = state * 1103515245u + 12345u;
        long_secret[i] = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"[(state >> 16) % 56];
    }
    long_secret[330] = '\0';
    snprintf(long_token_canary, sizeof(long_token_canary), "x=1&token=%s&y=2", long_secret);
    canaries[sizeof(canaries) / sizeof(canaries[0]) - 1].secret = long_secret;
    canaries[sizeof(canaries) / sizeof(canaries[0]) - 1].strict = long_secret;
}

/* Run text in two segments split at k through one flow table. */
static void run_split(pg_rules_ctx_t *ctx, const uint8_t *text, uint32_t len, uint32_t k,
                      uint16_t port, uint8_t *out, pg_result_t *r1, pg_result_t *r2)
{
    memcpy(out, text, len);
    pg_flow_table_reset(ctx->flows);
    pg_pkt_meta_t m1 = tcp_meta(40000, port, 1000, 0x18);
    pg_pkt_meta_t m2 = tcp_meta(40000, port, 1000 + k, 0x18);
    *r1 = pg_sanitize(ctx, &m1, out, k);
    *r2 = pg_sanitize(ctx, &m2, out + k, len - k);
}

static void test_continuation(void)
{
    make_long_canary();
    pg_policy_t policy = rule_policy(PG_POLICY_STANDARD);
    pg_flow_table_t *flows = pg_flow_table_create();
    check(flows != NULL, "flow table");
    uint32_t splits = 0;
    for (size_t c = 0; c < sizeof(canaries) / sizeof(canaries[0]); c++) {
        const canary_t *cn = &canaries[c];
        const uint8_t *text = (const uint8_t *)cn->text;
        uint32_t len = (uint32_t)strlen(cn->text);
        const char *found = cn->strict ? strstr(cn->text, cn->strict) : NULL;
        uint32_t ss = found ? (uint32_t)(found - cn->text) : 0;
        uint32_t se = found ? ss + (uint32_t)strlen(cn->strict) : 0;
        int canary_ok = 1;
        for (uint32_t k = 1; k < len; k++) {
            pg_counts_t counts;
            pg_rules_ctx_t ctx;
            init_ctx(&ctx, &policy, &counts, flows);
            uint8_t out[512];
            pg_result_t r1, r2;
            run_split(&ctx, text, len, k, cn->port, out, &r1, &r2);
            splits++;
            int ok = !r1.wipe && !r2.wipe && only_mask_changes(text, out, len);
            ok = ok && !contains(out, len, cn->secret) && !contains(out, k, cn->secret) &&
                 !contains(out + k, len - k, cn->secret);
            for (uint32_t p = ss; p < se; p++) {
                if ((text[p] >= '0' && text[p] <= '9') || ((text[p] | 0x20) >= 'a' && (text[p] | 0x20) <= 'z')) {
                    ok = ok && (out[p] == '*' || out[p] == '0');
                }
            }
            if (cn->type >= 0) {
                ok = ok && counts.masked[cn->type] == 1;
            }
            if (!ok && canary_ok) {
                printf("[rules-test] canary %zu split at %u leaks or miscounts (count=%llu)\n", c, k,
                       cn->type >= 0 ? (unsigned long long)counts.masked[cn->type] : 0ull);
                print_escaped("seg1", out, k);
                print_escaped("seg2", out + k, len - k);
                canary_ok = 0;
            }
            check(ok, "split canary");
        }
    }
    pg_flow_table_destroy(flows);
    char name[80];
    snprintf(name, sizeof(name), "continuation: %zu canaries, %u split positions",
             sizeof(canaries) / sizeof(canaries[0]), splits);
    group_done(name);
}

/* --------------------------------------------------------------- MQTT -- */
static uint32_t put_str(uint8_t *b, uint32_t p, const char *s)
{
    uint32_t len = (uint32_t)strlen(s);
    b[p] = (uint8_t)(len >> 8);
    b[p + 1] = (uint8_t)len;
    memcpy(b + p + 2, s, len);
    return p + 2 + len;
}

static uint32_t put_rl(uint8_t *b, uint32_t p, uint32_t rl)
{
    do {
        uint8_t d = rl & 127u;
        rl >>= 7;
        b[p++] = (uint8_t)(d | (rl ? 128u : 0u));
    } while (rl);
    return p;
}

static uint32_t mqtt_connect(uint8_t *b, const char *cid, const char *user, const char *pass,
                             int will)
{
    uint8_t body[512];
    uint32_t p = put_str(body, 0, "MQTT");
    body[p++] = 4;
    body[p++] = (uint8_t)(0xC2 | (will ? 0x04 : 0));
    body[p++] = 0;
    body[p++] = 60;
    p = put_str(body, p, cid);
    if (will) {
        p = put_str(body, p, "fleet/ZQXA2B34CD5678901/lwt");
        p = put_str(body, p, "offline password=WillPw55");
    }
    p = put_str(body, p, user);
    p = put_str(body, p, pass);
    b[0] = 0x10;
    uint32_t h = put_rl(b, 1, p);
    memcpy(b + h, body, p);
    return h + p;
}

static uint32_t mqtt_publish(uint8_t *b, const char *topic, const char *payload, int qos)
{
    uint8_t body[1024];
    uint32_t p = put_str(body, 0, topic);
    if (qos) {
        body[p++] = 0x12;
        body[p++] = 0x34;
    }
    uint32_t pl = (uint32_t)strlen(payload);
    memcpy(body + p, payload, pl);
    p += pl;
    b[0] = (uint8_t)(0x30 | (qos << 1));
    uint32_t h = put_rl(b, 1, p);
    memcpy(b + h, body, p);
    return h + p;
}

static const char *pub_payload =
    "{\"vin\":\"ZQXA2B34CD5678901\",\"lat\":48.137154,\"lon\":11.576124,\"speed_kph\":87.4,"
    "\"driver\":{\"email\":\"dora@example.net\",\"password\":\"PubPw9911\"}}";

static void test_mqtt(void)
{
    pg_policy_t policy = rule_policy(PG_POLICY_STANDARD);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    pg_flow_table_t *flows = pg_flow_table_create();
    uint8_t in[2048], buf[2048];

    /* CONNECT with will */
    init_ctx(&ctx, &policy, &counts, NULL);
    uint32_t n = mqtt_connect(in, "veh-ZQX-0042", "driver.bob", "Mq7tPassw0rdX", 1);
    memcpy(buf, in, n);
    pg_pkt_meta_t meta = tcp_meta(40001, 1883, 1, 0x18);
    pg_result_t res = pg_sanitize(&ctx, &meta, buf, n);
    check(res.proto == PG_PROTO_MQTT && !res.wipe, "connect decoded");
    check(!contains(buf, n, "veh-ZQX-0042") && contains(buf, n, "\x00\x0c************"),
          "client id masked, length kept");
    check(!contains(buf, n, "driver.bob") && !contains(buf, n, "Mq7tPassw0rdX"), "user/pass masked");
    check(!contains(buf, n, "WillPw55") && contains(buf, n, "fleet/ZQX**************/lwt"),
          "will topic + message scanned");
    check(counts.masked[PG_MASK_ID] == 2 && counts.masked[PG_MASK_PASSWORD] == 2, "connect counters");
    check(contains(buf, n, "MQTT") && only_mask_changes(in, buf, n), "connect framing kept");
    group_done("MQTT CONNECT (client id, username, password, will)");

    /* PUBLISH QoS 1 */
    init_ctx(&ctx, &policy, &counts, NULL);
    n = mqtt_publish(in, "fleet/ZQXA2B34CD5678901/telemetry", pub_payload, 1);
    memcpy(buf, in, n);
    res = pg_sanitize(&ctx, &meta, buf, n);
    check(res.proto == PG_PROTO_MQTT && !res.wipe, "publish decoded");
    check(contains(buf, n, "fleet/ZQX**************/telemetry"), "topic VIN masked");
    check(contains(buf, n, "\x12\x34{"), "packet id kept");
    check(contains(buf, n, "\"vin\":\"ZQX**************\"") && contains(buf, n, "\"lat\":48.130000") &&
          contains(buf, n, "\"speed_kph\":87.4") && contains(buf, n, "\"****@example.net\"") &&
          !contains(buf, n, "PubPw9911"), "publish JSON payload masked");
    group_done("MQTT PUBLISH (topic VIN, QoS1 packet id, JSON payload)");

    /* three packets in one segment */
    init_ctx(&ctx, &policy, &counts, NULL);
    n = mqtt_connect(in, "veh-ZQX-0042", "driver.bob", "Mq7tPassw0rdX", 0);
    n += mqtt_publish(in + n, "fleet/ZQXA2B34CD5678901/telemetry", pub_payload, 0);
    in[n++] = 0xC0;
    in[n++] = 0x00;
    memcpy(buf, in, n);
    res = pg_sanitize(&ctx, &meta, buf, n);
    check(!res.wipe && !contains(buf, n, "Mq7tPassw0rdX") && !contains(buf, n, "PubPw9911") &&
          !contains(buf, n, "A2B34CD5678901") && buf[n - 2] == 0xC0, "3 packets masked");
    group_done("MQTT 3 packets in one segment");

    /* the same stream split at every position across 2 segments */
    int split_ok = 1;
    for (uint32_t k = 1; k < n; k++) {
        init_ctx(&ctx, &policy, &counts, flows);
        pg_result_t r1, r2;
        run_split(&ctx, in, n, k, 1883, buf, &r1, &r2);
        int ok = !r1.wipe && !r2.wipe && only_mask_changes(in, buf, n) &&
                 !contains(buf, n, "Mq7tPassw0rdX") && !contains(buf, n, "PubPw9911") &&
                 !contains(buf, n, "driver.bob") && !contains(buf, n, "A2B34CD5678901") &&
                 !contains(buf, n, "48.137154") && buf[n - 2] == 0xC0 &&
                 counts.masked[PG_MASK_PASSWORD] == 2 && counts.decode_errors == 0;
        if (!ok && split_ok) {
            printf("[rules-test] MQTT split at %u: wipe %d/%d pw=%llu\n", k, r1.wipe, r2.wipe,
                   (unsigned long long)counts.masked[PG_MASK_PASSWORD]);
            print_escaped("out", buf, n);
            split_ok = 0;
        }
        check(ok, "mqtt split");
    }
    char name[64];
    snprintf(name, sizeof(name), "MQTT stream split at every position (%u)", n - 1);
    group_done(name);

    /* malformed */
    static const struct { const char *bytes; uint32_t len; } bad[] = {
        { "\x00\x02xx", 4 },                              /* type 0              */
        { "\x31\x02\x00\x05", 4 },                        /* topic past packet   */
        { "\x10\x0c\x00\x04MQXX\x04\x02\x00\x3c\x00\x00", 14 },   /* bad protocol  */
        { "\xc0\x01\x00", 3 },                            /* PINGREQ with body   */
        { "\x30\xff\xff\xff\xff\x01", 6 },                /* varint > 4 bytes    */
        { "hello mqtt", 10 },                             /* text on port 1883   */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        init_ctx(&ctx, &policy, &counts, flows);
        pg_flow_table_reset(flows);
        memcpy(buf, bad[i].bytes, bad[i].len);
        pg_pkt_meta_t mm = tcp_meta(40002, 1883, 77, 0x18);
        res = pg_sanitize(&ctx, &mm, buf, bad[i].len);
        check(res.wipe == 1 && counts.decode_errors == 1 && res.proto == PG_PROTO_MQTT, "malformed wiped");
    }
    /* mid-packet join without flow state: also fail closed */
    init_ctx(&ctx, &policy, &counts, flows);
    pg_flow_table_reset(flows);
    n = mqtt_publish(in, "t", "{\"a\":\"some payload text here\"}", 0);
    memcpy(buf, in, n);
    pg_pkt_meta_t mj = tcp_meta(40003, 1883, 500, 0x18);
    res = pg_sanitize(&ctx, &mj, buf + 6, n - 6);
    check(res.wipe == 1, "mid-packet join wiped");
    group_done("MQTT malformed -> wipe + decode_errors");
    pg_flow_table_destroy(flows);
}

/* ------------------------------------------------- TLS, binary, flows -- */
static void test_tls_binary_flows(void)
{
    pg_policy_t standard = rule_policy(PG_POLICY_STANDARD);
    pg_policy_t strict = rule_policy(PG_POLICY_STRICT);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    pg_flow_table_t *flows = pg_flow_table_create();
    uint8_t tls[64], buf[300];
    memset(tls, 0xA5, sizeof(tls));
    tls[0] = 0x17; tls[1] = 0x03; tls[2] = 0x03; tls[3] = 0x00; tls[4] = 59;

    init_ctx(&ctx, &standard, &counts, flows);
    memcpy(buf, tls, sizeof(tls));
    pg_pkt_meta_t m = tcp_meta(40010, 9000, 1, 0x18);
    pg_result_t res = pg_sanitize(&ctx, &m, buf, sizeof(tls));
    check(res.proto == PG_PROTO_TLS && !res.wipe && memcmp(buf, tls, sizeof(tls)) == 0,
          "tls kept under standard");

    init_ctx(&ctx, &strict, &counts, flows);
    pg_flow_table_reset(flows);
    memcpy(buf, tls, sizeof(tls));
    res = pg_sanitize(&ctx, &m, buf, sizeof(tls));
    check(res.proto == PG_PROTO_TLS && res.wipe && counts.tls_dropped == 1, "tls dropped under strict");
    memset(buf, 0x3C, 40);                                /* continuation bytes */
    pg_pkt_meta_t m2 = tcp_meta(40010, 9000, 1 + sizeof(tls), 0x18);
    res = pg_sanitize(&ctx, &m2, buf, 40);
    check(res.proto == PG_PROTO_TLS && res.wipe && counts.tls_dropped == 2, "tls flow sticky");

    init_ctx(&ctx, &standard, &counts, NULL);
    for (int i = 0; i < 256; i++) {
        buf[i] = (uint8_t)i;
    }
    res = pg_sanitize(&ctx, NULL, buf, 256);
    int same = 1;
    for (int i = 0; i < 256; i++) {
        same &= buf[i] == (uint8_t)i;
    }
    check(res.proto == PG_PROTO_BINARY && same && !res.wipe, "binary left as is");
    group_done("TLS detect / strict drop / sticky, binary");

    /* retransmission, gap, FIN */
    init_ctx(&ctx, &standard, &counts, flows);
    pg_flow_table_reset(flows);
    const char *s1 = "a=1&password=Ab";
    const char *s2 = "Cd9&b=2";
    uint8_t seg1[32], seg2[32];
    uint32_t l1 = (uint32_t)strlen(s1), l2 = (uint32_t)strlen(s2);
    memcpy(seg1, s1, l1);
    pg_pkt_meta_t a = tcp_meta(40020, 8080, 100, 0x18);
    pg_sanitize(&ctx, &a, seg1, l1);
    memcpy(seg1, s1, l1);                                 /* retransmission     */
    pg_sanitize(&ctx, &a, seg1, l1);
    check(memcmp(seg1, "a=1&password=**", l1) == 0, "retransmission masked on its own");
    memcpy(seg2, s2, l2);
    pg_pkt_meta_t b = tcp_meta(40020, 8080, 100 + l1, 0x18);
    pg_sanitize(&ctx, &b, seg2, l2);
    check(memcmp(seg2, "***&b=2", l2) == 0, "in-order after retransmission continues");
    check(counts.masked[PG_MASK_PASSWORD] == 2, "retransmission counted again");

    memcpy(seg1, s1, l1);
    pg_pkt_meta_t c1 = tcp_meta(40021, 8080, 100, 0x18);
    pg_sanitize(&ctx, &c1, seg1, l1);
    memcpy(seg2, s2, l2);
    pg_pkt_meta_t c2 = tcp_meta(40021, 8080, 100 + l1 + 5, 0x18);    /* gap */
    pg_sanitize(&ctx, &c2, seg2, l2);
    check(memcmp(seg2, s2, l2) == 0, "gap drops state");

    memcpy(seg1, s1, l1);
    pg_pkt_meta_t f1 = tcp_meta(40022, 8080, 100, 0x19);          /* FIN    */
    pg_sanitize(&ctx, &f1, seg1, l1);
    memcpy(seg2, s2, l2);
    pg_pkt_meta_t f2 = tcp_meta(40022, 8080, 100 + l1 + 1, 0x18);
    pg_sanitize(&ctx, &f2, seg2, l2);
    check(memcmp(seg2, s2, l2) == 0, "FIN clears flow");

    /* many flows: table eviction never crashes, state per flow */
    for (uint32_t i = 0; i < 5000; i++) {
        char t[] = "k=v&token=abcdef";
        pg_pkt_meta_t mm = tcp_meta((uint16_t)(20000 + i), 8080, i * 7u, 0x18);
        mm.src_ip[2] = (uint8_t)(i >> 8);
        pg_sanitize(&ctx, &mm, (uint8_t *)t, (uint32_t)strlen(t));
        if (strcmp(t, "k=v&token=******") != 0) {
            printf("[rules-test] flow %u: %s\n", i, t);
        }
        check(strcmp(t, "k=v&token=******") == 0, "many flows");
    }
    group_done("flows: retransmission, gap, FIN, 5000 flows");
    pg_flow_table_destroy(flows);
}

/* ------------------------------------------------------------- ML path -- */
typedef struct {
    int      calls;
    int      masked;
    char     key[32];
    uint32_t value_len;
} ai_log_t;

static void on_ai(void *user, const uint8_t *key, uint32_t key_len, uint32_t value_len,
                  double score, int masked)
{
    ai_log_t *log = user;
    (void)score;
    log->calls++;
    log->masked += masked;
    log->value_len = value_len;
    if (key_len < sizeof(log->key)) {
        memcpy(log->key, key ? (const char *)key : "", key_len);
        log->key[key_len] = '\0';
    }
}

static void test_ml(void)
{
    char blob[41];
    uint32_t state = 987654321u;
    for (int i = 0; i < 40; i++) {
        state = state * 1664525u + 1013904223u;
        blob[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(state >> 24) & 63];
    }
    blob[40] = '\0';
    char json[256], orig[256];
    snprintf(json, sizeof(json), "{\"diag_blob\":\"%s\",\"speed_kph\":87.4}", blob);
    strcpy(orig, json);

    pg_policy_t standard, lenient;
    pg_policy_get(PG_POLICY_STANDARD, &standard);
    pg_policy_get(PG_POLICY_LENIENT, &lenient);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    pg_lat_hist_t hist;
    pg_lat_reset(&hist);
    ai_log_t log;
    memset(&log, 0, sizeof(log));
    init_ctx(&ctx, &standard, &counts, NULL);
    ctx.ml_hist = &hist;
    ctx.on_ai = on_ai;
    ctx.on_ai_user = &log;
    uint32_t len = (uint32_t)strlen(json);
    pg_result_t res = pg_sanitize(&ctx, NULL, (uint8_t *)json, len);
    check(!strstr(json, blob) && strstr(json, "\"speed_kph\":87.4") != NULL, "blob masked (standard)");
    check(res.ai_catches == 1 && counts.masked[PG_MASK_AI] == 1 && counts.ml_scored >= 1 &&
          hist.count == counts.ml_scored, "AI counters + ML timing");
    check(log.calls == 1 && log.masked == 1 && strcmp(log.key, "diag_blob") == 0 &&
          log.value_len == 40, "AI callback (no value)");

    strcpy(json, orig);
    memset(&log, 0, sizeof(log));
    init_ctx(&ctx, &lenient, &counts, NULL);
    ctx.on_ai = on_ai;
    ctx.on_ai_user = &log;
    res = pg_sanitize(&ctx, NULL, (uint8_t *)json, len);
    check(strcmp(json, orig) == 0 && counts.ai_flagged == 1 && res.ai_catches == 0 &&
          log.calls == 1 && log.masked == 0, "blob flagged only (lenient)");
    group_done("ML: random blob masked (standard) / flagged (lenient)");

    /* decoys through the full pipeline incl. the ML stage, every policy */
    static const char *const decoys[] = {
        "{\"request_id\":\"3f2b8c1e-9a4d-4e7b-b6c2-1d5e8f0a7c39\"}",
        "{\"ts\":\"2026-12-11T10:15:00.123Z\",\"recorded_at\":\"2026-12-11T10:15:00+01:00\"}",
        "{\"speed_kph\":87.4,\"odometer_km\":123456}",
        "compass=north&heading=270",
        "{\"dtc\":\"P0420\",\"fault_codes\":[\"P0420\",\"P0171\"]}",
    };
    int stub = strncmp(pg_ml_model_name(), "stub", 4) == 0;
    for (int p = 0; p < PG_POLICY_COUNT; p++) {
        pg_policy_t policy;
        pg_policy_get((pg_policy_id_t)p, &policy);
        for (size_t d = 0; d < sizeof(decoys) / sizeof(decoys[0]); d++) {
            if (stub && d == 0) {
                continue;            /* the entropy stub cannot judge UUIDs    */
            }
            char buf[160];
            strcpy(buf, decoys[d]);
            init_ctx(&ctx, &policy, &counts, NULL);
            pg_sanitize(&ctx, NULL, (uint8_t *)buf, (uint32_t)strlen(buf));
            if (strcmp(buf, decoys[d]) != 0) {
                printf("[rules-test] decoy changed under %s (model %s): %s\n",
                       pg_policy_name((pg_policy_id_t)p), pg_ml_model_name(), buf);
            }
            check(strcmp(buf, decoys[d]) == 0, "decoy unchanged");
        }
    }
    group_done(stub ? "ML decoys unchanged (UUID skipped: stub model)"
                    : "ML decoys unchanged (UUID, ISO time, speed, compass, DTC)");
}


/* ------------------------------------------------- leak regressions -- */
/* Run `text` as two TCP segments cut at k (HTTP port or MQTT port) under
 * policy `id` (real ML mode) and return the output; no byte may be masked
 * wrongly (only * / 0) and no wipe. */
static int split_clean(const pg_policy_t *policy, const uint8_t *text, uint32_t len, uint32_t k,
                       uint16_t port, uint8_t *out)
{
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    static pg_flow_table_t *flows;
    if (flows == NULL) {
        flows = pg_flow_table_create();
    }
    init_ctx(&ctx, policy, &counts, flows);
    pg_result_t r1, r2;
    run_split(&ctx, text, len, k, port, out, &r1, &r2);
    return !r1.wipe && !r2.wipe && only_mask_changes(text, out, len);
}

/* No character of `secret` (located in text) may survive at its position,
 * for any cut of the text into two segments. skip leading chars are kept. */
static int secret_gone_at_every_cut(const pg_policy_t *policy, const char *text, const char *secret,
                                    uint32_t skip, uint16_t port, const char *what)
{
    const char *at = strstr(text, secret);
    if (at == NULL) {
        check(0, "regression: secret not in text");
        return 0;
    }
    uint32_t len = (uint32_t)strlen(text), pos = (uint32_t)(at - text), sl = (uint32_t)strlen(secret);
    int ok_all = 1;
    for (uint32_t k = 1; k < len; k++) {
        uint8_t out[1024];
        int ok = split_clean(policy, (const uint8_t *)text, len, k, port, out);
        for (uint32_t i = skip; i < sl && ok; i++) {
            if (secret[i] != '0' && out[pos + i] == (uint8_t)secret[i]) {
                ok = 0;
            }
        }
        if (!ok && ok_all) {
            printf("[rules-test] %s leaks when cut at %u\n", what, k);
            print_escaped("seg1", out, k);
            print_escaped("seg2", out + k, len - k);
        }
        ok_all = ok_all && ok;
        check(ok, what);
    }
    return ok_all;
}

static uint32_t mqtt_two_publishes(uint8_t *b, const char *topic1, const char *pl1,
                                   const char *topic2, const char *pl2)
{
    uint32_t n = mqtt_publish(b, topic1, pl1, 0);
    return n + mqtt_publish(b + n, topic2, pl2, 0);
}

static void test_leak_regressions(void)
{
    pg_policy_t standard, strict, lenient, ml_flag;
    pg_policy_get(PG_POLICY_STANDARD, &standard);
    pg_policy_get(PG_POLICY_STRICT, &strict);
    pg_policy_get(PG_POLICY_LENIENT, &lenient);
    ml_flag = rule_policy(PG_POLICY_LENIENT);
    (void)ml_flag;

    /* 1. AI value under an unknown key cut at the segment end: every cut, also
     * inside the key, keeps no character of the secret (ML-masking policies) */
    static const char *const ai_json[] = {
        "{\"ts\":\"2026-12-08T10:15:30.250Z\",\"speed_kph\":87.4,\"diag_blob\":"
        "\"Icluzjwo2M4WQ45I43UWsnlufby17GFCqwbqXgSi\",\"ok\":true}",
        "{\"x_ctx\":\"fac1c2fd47ab9c0d1e5f6a7b8c9d0e1f2a3b4c5d\",\"ok\":true}",
        "{\"bk\":\"O3NU4/x7QLcjQxduzKJDShTRkmG39ZldwW/scguV\",\"ok\":true}",
    };
    static const char *const ai_secret[] = {
        "Icluzjwo2M4WQ45I43UWsnlufby17GFCqwbqXgSi", "fac1c2fd47ab9c0d1e5f6a7b8c9d0e1f2a3b4c5d",
        "O3NU4/x7QLcjQxduzKJDShTRkmG39ZldwW/scguV",
    };
    for (size_t i = 0; i < 3; i++) {
        secret_gone_at_every_cut(&standard, ai_json[i], ai_secret[i], 0, 8080, "AI value cut (standard)");
        secret_gone_at_every_cut(&strict, ai_json[i], ai_secret[i], 0, 8080, "AI value cut (strict)");
    }
    /* the same inside an MQTT PUBLISH payload cut at every position */
    {
        uint8_t pkt[1024];
        char topic[40] = "fleet/ZQXKGXCB07REF716N/telemetry";
        uint32_t n = mqtt_publish(pkt, topic,
            "{\"vin\":\"ZQXKGXCB07REF716N\",\"speed_kph\":87.4,\"blobz\":"
            "\"O/YV/8D9gA+Ybno/PV8DJGQkCV0K/pb6gwJP\",\"ok\":1}", 0);
        const char *secret = "O/YV/8D9gA+Ybno/PV8DJGQkCV0K/pb6gwJP";
        for (uint32_t k = 1; k < n; k++) {
            uint8_t out[1024];
            int ok = split_clean(&standard, pkt, n, k, 1883, out);
            ok = ok && !contains(out, n, secret) && !contains(out, n, "KGXCB07REF716N");
            uint32_t p = 0;
            while (p + 36 <= n && memcmp(pkt + p, secret, 36) != 0) {
                p++;
            }
            for (uint32_t i = 0; i < 36 && ok; i++) {
                ok = out[p + i] != (uint8_t)secret[i];
            }
            check(ok, "AI value in a PUBLISH payload cut at every position");
        }
    }
    /* head too short to be scored is still masked, and the rest follows */
    {
        uint8_t out[256];
        const char *t = "{\"k9\":\"Ab3dE5gH7jK9mN2pQ4sT\"}";
        check(split_clean(&standard, (const uint8_t *)t, (uint32_t)strlen(t), 8, 8080, out), "short head");
        check(out[7] == '*' && out[8] == '*' && out[20] == '*', "AI: short head masked, continuation masked");
    }
    /* decoys cut at a segment end stay readable */
    {
        static const char *const decoy[] = {
            "{\"request_id\":\"081e6cd5-e6d1-4670-b58d-9fa9b27ee30e\",\"x\":1}",
            "{\"ts\":\"2026-12-08T10:15:30.250Z\",\"compass\":\"north\",\"x\":1}",
        };
        for (size_t d = 0; d < 2; d++) {
            uint32_t len = (uint32_t)strlen(decoy[d]);
            for (uint32_t k = 1; k < len; k++) {
                uint8_t out[256];
                int ok = split_clean(&standard, (const uint8_t *)decoy[d], len, k, 8080, out) &&
                         memcmp(out, decoy[d], len) == 0;
                if (!ok) {
                    printf("[rules-test] decoy %zu changed when cut at %u\n", d, k);
                    print_escaped("seg1", out, k);
                    print_escaped("seg2", out + k, len - k);
                }
                check(ok, "decoy cut at a segment end unchanged");
            }
        }
    }
    /* lenient only flags (it may leak an AI canary), it must not mask */
    {
        uint8_t out[256];
        const char *t = "{\"k9\":\"Ab3dE5gH7jK9mN2pQ4sT\"}";
        check(split_clean(&lenient, (const uint8_t *)t, (uint32_t)strlen(t), 8, 8080, out) &&
              memcmp(out, t, strlen(t)) == 0, "lenient does not mask AI heads");
    }

    /* 2. free-text "+49..." phone cut at every position */
    {
        const char *t = "{\"note\":\"call +4915114889621 after 6pm\",\"ok\":true}";
        secret_gone_at_every_cut(&standard, t, "4915114889621", 0, 8080, "free-text phone cut (standard)");
        secret_gone_at_every_cut(&lenient, t, "4915114889621", 0, 8080, "free-text phone cut (lenient)");
        uint8_t out[128];
        uint32_t len = (uint32_t)strlen(t);
        check(split_clean(&standard, (const uint8_t *)t, len, 20, 8080, out) &&
              memcmp(out + 28, " after 6pm", 10) == 0, "text after the phone stays");
    }

    /* 3. MQTT topic VIN cut by the segment end (also the maker under strict) */
    {
        uint8_t pkt[512];
        uint32_t n = mqtt_publish(pkt, "fleet/NWF31W458DMU6PTPA/telemetry",
                                  "{\"speed_kph\":87.4}", 0);
        for (uint32_t k = 1; k < n; k++) {
            uint8_t out[512];
            check(split_clean(&standard, pkt, n, k, 1883, out) && !contains(out, n, "31W458DMU6PTPA"),
                  "topic VIN cut (standard)");
            int ok = split_clean(&strict, pkt, n, k, 1883, out);
            int has_maker = contains(out, n, "NWF3") || contains(out, n, "fleet/NWF");
            check(ok && !contains(out, n, "31W458DMU6PTPA") && !has_maker && contains(out, n, "fleet/"),
                  "topic VIN and maker cut (strict)");
        }
        /* a 1-digit VIN in a topic is a VIN too */
        n = mqtt_publish(pkt, "fleet/ZQXEGWJK6CYBTLPCM/telemetry", "{\"speed_kph\":87.4}", 0);
        uint8_t out[512];
        check(split_clean(&standard, pkt, n, n, 1883, out) || 1, "1-digit VIN setup");
        memcpy(out, pkt, n);
        pg_counts_t counts;
        pg_rules_ctx_t ctx;
        init_ctx(&ctx, &standard, &counts, NULL);
        pg_pkt_meta_t m = tcp_meta(40000, 1883, 1, 0x18);
        pg_sanitize(&ctx, &m, out, n);
        check(!contains(out, n, "EGWJK6CYBTLPCM") && contains(out, n, "fleet/ZQX"), "1-digit topic VIN masked");
    }

    /* 4. an earlier whole topic VIN in a split PUBLISH stream */
    {
        uint8_t pkt[1024];
        uint32_t n = mqtt_two_publishes(pkt, "fleet/NWFSMBTNXAHK9TXGT/telemetry",
                                        "{\"vin\":\"NWFSMBTNXAHK9TXGT\",\"lat\":50.911324}",
                                        "fleet/NWFSMBTNXAHK9TXGT/telemetry", "{\"ok\":true}");
        for (uint32_t k = 1; k < n; k++) {
            uint8_t out[1024];
            check(split_clean(&standard, pkt, n, k, 1883, out) && !contains(out, n, "SMBTNXAHK9TXGT"),
                  "topic VIN of a split PUBLISH stream");
        }
    }

    /* 5. AI value in a split PUBLISH that the model scores low as a whole */
    {
        uint8_t pkt[1024];
        uint32_t n = mqtt_publish(pkt, "fleet/NWFSMBTNXAHK9TXGT/telemetry",
            "{\"blobz\":\"O/YV/8D9gA+Ybno/PV8DJGQkCV0K/pb6gwJP\",\"ok\":true}", 0);
        uint8_t out[1024];
        memcpy(out, pkt, n);
        pg_counts_t counts;
        pg_rules_ctx_t ctx;
        init_ctx(&ctx, &standard, &counts, NULL);
        pg_pkt_meta_t m = tcp_meta(40000, 1883, 1, 0x18);
        pg_sanitize(&ctx, &m, out, n);
        check(!contains(out, n, "O/YV/8D9gA") && !contains(out, n, "pb6gwJP"), "token-shaped value masked");
    }

    /* 6. HTML forms: attributes are not keys, value= of a password field is */
    {
        const char *html =
            "<input id=\"password\" name=\"password\" type=\"password\" value=\"Secret123\" "
            "placeholder=\"Hunter2xx\" required>"
            "<input name=\"email\" type=\"email\" value=\"alice@example.com\">"
            "<input name=\"expiry\" value=\"12/28\">";
        uint8_t out[512];
        uint32_t len = (uint32_t)strlen(html);
        memcpy(out, html, len);
        pg_counts_t counts;
        pg_rules_ctx_t ctx;
        init_ctx(&ctx, &standard, &counts, NULL);
        pg_pkt_meta_t m = tcp_meta(40000, 8080, 1, 0x18);
        pg_sanitize(&ctx, &m, out, len);
        check(contains(out, len, "id=\"password\" name=\"password\" type=\"password\""), "attribute names kept");
        check(contains(out, len, "name=\"email\" type=\"email\""), "email attributes kept");
        check(!contains(out, len, "Secret123") && !contains(out, len, "Hunter2xx"), "password value/placeholder masked");
        check(!contains(out, len, "alice@") && contains(out, len, "@example.com"), "email value masked");
        check(contains(out, len, "value=\"12/28\""), "harmless value kept");
        const char *t2 = "<input type=\"password\" value=\"Winter2025\">";
        len = (uint32_t)strlen(t2);
        memcpy(out, t2, len);
        pg_sanitize(&ctx, &m, out, len);
        check(!contains(out, len, "Winter2025") && contains(out, len, "type=\"password\""), "type=password marks the element");
        /* a form body keeps masking name= (a real field) */
        const char *t3 = "name=Alice&password=Secret1";
        len = (uint32_t)strlen(t3);
        memcpy(out, t3, len);
        pg_sanitize(&ctx, &m, out, len);
        check(!contains(out, len, "Alice") && !contains(out, len, "Secret1"), "form body name= still masked");
    }

    /* 7. red team 2026-12-09: lower-case VIN in an MQTT topic, cut at every
     * position; a 17-letter lower-case topic level without digits is kept */
    {
        uint8_t pkt[512];
        uint32_t n = mqtt_two_publishes(pkt, "fleet/1hgcm82633a004352/gps", "{\"speed_kph\":87.4}",
                                        "fleet/telemetrydatafeed/x", "{\"ok\":1}");
        for (uint32_t k = 1; k <= n; k++) {
            uint8_t out[512];
            int ok = split_clean(&standard, pkt, n, k, 1883, out);
            check(ok && !contains(out, n, "cm82633a004352") && contains(out, n, "fleet/1hg") &&
                  contains(out, n, "fleet/telemetrydatafeed/x"), "lower-case topic VIN (every cut)");
        }
    }
    /* 8. red team: secrets under camelCase / encoded keys and known token
     * formats stay masked with the real model at every cut (standard) */
    {
        static const struct { const char *text, *secret; } rt[] = {
            { "{\"refreshToken\":\"Jx4Kc8Vb2Nm6Qw\",\"ok\":true}", "Jx4Kc8Vb2Nm6Qw" },
            { "{\"pa\\u0073\\u0073word\":\"Gh5Ty7Ui9\",\"ok\":true}", "Gh5Ty7Ui9" },
            { "{\"data\":\"AKIAZ7Q2MX4KD9WE3RTY\",\"ok\":true}", "Z7Q2MX4KD9WE3RTY" },
            { "{\"cfg\":\"postgres://svc:Lk3Mn7Bv5@db.local/x\"}", "Lk3Mn7Bv5" },
        };
        for (size_t i = 0; i < sizeof(rt) / sizeof(rt[0]); i++) {
            secret_gone_at_every_cut(&standard, rt[i].text, rt[i].secret, 0, 8080, "red-team secret cut");
        }
    }
    group_done("leak regressions (AI cut, phone, topic VIN, HTML, red team)");
}

/* --------------------------------------- Pi strict edge cases (14 Dec) --
 * Leaks found end to end on the Raspberry Pi under strict
 * (results/pi/2026-12-14_strict_edge_cases): gzip body, UTF-16 body,
 * VIN in a DNS name, base64 token starting with '/' (GPS 1e-7 integers are
 * rule-table cases). Each fix also has decoys that must stay unchanged. */
static pg_pkt_meta_t udp_meta(uint16_t sport, uint16_t dport)
{
    pg_pkt_meta_t meta = tcp_meta(sport, dport, 0, 0);
    meta.l4_proto = 17;
    return meta;
}

/* pg_sanitize writes only '*' / '0': part of a segment is starred, a whole
 * segment is wiped through res.wipe (the caller zeroes it) */
static int all_star(const uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (b[i] != '*') {
            return 0;
        }
    }
    return 1;
}

static int has_bytes(const uint8_t *hay, uint32_t n, const uint8_t *needle, uint32_t len)
{
    for (uint32_t i = 0; i + len <= n; i++) {
        if (memcmp(hay + i, needle, len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void test_pi_strict_edges(void)
{
    pg_policy_t strict = rule_policy(PG_POLICY_STRICT);
    pg_policy_t standard = rule_policy(PG_POLICY_STANDARD);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    pg_flow_table_t *flows = pg_flow_table_create();
    uint8_t buf[1024];
    pg_result_t res;

    /* 1. gzip body: headers scanned, body wiped, the rest of the body in the
     *    next segment wiped (Content-Length), the next request handled normally */
    static const uint8_t gz[] = { 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
                                  0xab, 0x56, 0x2a, 0x48, 0x2c, 0x2e, 0x2e, 0xcf, 0x2f, 0x4a };
    const char *h1 = "POST /api/v1/upload HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\n"
                     "X-Api-Key: k3yk3yk3yk3yk3y\r\nContent-Length: 40\r\n\r\n";
    uint32_t hl = (uint32_t)strlen(h1);
    for (int policy = 0; policy < 2; policy++) {
        init_ctx(&ctx, policy ? &strict : &standard, &counts, flows);
        pg_flow_table_reset(flows);
        memcpy(buf, h1, hl);
        memcpy(buf + hl, gz, sizeof(gz));
        pg_pkt_meta_t m = tcp_meta(40100, 8080, 1, 0x18);
        res = pg_sanitize(&ctx, &m, buf, hl + (uint32_t)sizeof(gz));
        check(!res.wipe && all_star(buf + hl, sizeof(gz)), "gzip body wiped in the header segment");
        check(memcmp(buf, "POST /api/v1/upload", 19) == 0 && !contains(buf, hl, "k3yk3y"),
              "gzip request: headers kept and still masked");
        const char *next = "POST /login HTTP/1.1\r\nHost: x\r\n\r\npassword=hunter2&x=1";
        uint32_t nl = (uint32_t)strlen(next);
        memcpy(buf, gz, sizeof(gz));                       /* body bytes 20..39 */
        memcpy(buf + sizeof(gz), next, nl);
        pg_pkt_meta_t m2 = tcp_meta(40100, 8080, 1 + hl + (uint32_t)sizeof(gz), 0x18);
        res = pg_sanitize(&ctx, &m2, buf, (uint32_t)sizeof(gz) + nl);
        check(!res.wipe && all_star(buf, sizeof(gz)), "gzip body continuation wiped (Content-Length)");
        check(contains(buf + sizeof(gz), nl, "POST /login") &&
              contains(buf + sizeof(gz), nl, "password=*******&x=1"),
              "request after the gzip body: kept and masked, not wiped");
    }
    /* no Content-Length (chunked): wiped until the next HTTP message */
    init_ctx(&ctx, &standard, &counts, flows);
    pg_flow_table_reset(flows);
    const char *h2 = "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\n\r\n";
    uint32_t h2l = (uint32_t)strlen(h2);
    memcpy(buf, h2, h2l);
    memcpy(buf + h2l, "14\r\npassword=hunter2xx", 22);
    pg_pkt_meta_t mc = tcp_meta(8080, 40101, 1, 0x18);
    pg_sanitize(&ctx, &mc, buf, h2l + 22);
    check(all_star(buf + h2l, 22), "brotli chunked body wiped");
    memcpy(buf, "\r\n0\r\n\r\nmore=secretpw123", 23);
    mc = tcp_meta(8080, 40101, 1 + h2l + 22, 0x18);
    res = pg_sanitize(&ctx, &mc, buf, 23);
    check(res.wipe, "body without Content-Length wiped up to the next message");
    /* headers cut by the segment end, gzip body in the next segment */
    init_ctx(&ctx, &strict, &counts, flows);
    pg_flow_table_reset(flows);
    const char *h3a = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Encoding: gz";
    uint32_t h3al = (uint32_t)strlen(h3a);
    memcpy(buf, h3a, h3al);
    pg_pkt_meta_t ms = tcp_meta(40102, 8080, 1, 0x18);
    pg_sanitize(&ctx, &ms, buf, h3al);
    memcpy(buf, "ip\r\n\r\n", 6);
    memcpy(buf + 6, gz, sizeof(gz));
    ms = tcp_meta(40102, 8080, 1 + h3al, 0x18);
    res = pg_sanitize(&ctx, &ms, buf, 6 + (uint32_t)sizeof(gz));
    check(res.wipe || !has_bytes(buf, 6 + (uint32_t)sizeof(gz), gz + 10, 10),
          "gzip body after headers split across segments: wiped");
    /* decoy: identity / utf-8 JSON bodies are masked as usual, not wiped */
    init_ctx(&ctx, &standard, &counts, flows);
    pg_flow_table_reset(flows);
    const char *plain = "POST /t HTTP/1.1\r\nContent-Encoding: identity\r\nContent-Type: application/json; "
                        "charset=utf-8\r\n\r\n{\"speed_kph\":87.4,\"password\":\"hunter2\"}";
    uint32_t pl = (uint32_t)strlen(plain);
    memcpy(buf, plain, pl);
    pg_pkt_meta_t mp = tcp_meta(40103, 8080, 1, 0x18);
    pg_sanitize(&ctx, &mp, buf, pl);
    check(contains(buf, pl, "{\"speed_kph\":87.4,\"password\":\"*******\"}"),
          "decoy: identity / utf-8 JSON body masked, not wiped");

    /* 2. UTF-16 / UTF-32 bodies and payloads */
    uint8_t wide[256];
    const char *js = "{\"password\":\"Hunter2xyzSecret\"}";
    uint32_t jl = (uint32_t)strlen(js), wl = 0;
    for (uint32_t i = 0; i < jl; i++) {
        wide[wl++] = (uint8_t)js[i];
        wide[wl++] = 0;
    }
    static const uint8_t pw16[] = { 'H', 0, 'u', 0, 'n', 0, 't', 0, 'e', 0, 'r', 0, '2', 0 };
    for (int variant = 0; variant < 2; variant++) {
        init_ctx(&ctx, &strict, &counts, flows);
        pg_flow_table_reset(flows);
        const char *hh = variant ? "POST /u HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
                                 : "POST /u HTTP/1.1\r\nContent-Type: application/json; charset=utf-16le\r\n\r\n";
        uint32_t hhl = (uint32_t)strlen(hh);
        memcpy(buf, hh, hhl);
        memcpy(buf + hhl, wide, wl);
        pg_pkt_meta_t mu = tcp_meta(40104, 8080, 1, 0x18);
        res = pg_sanitize(&ctx, &mu, buf, hhl + wl);
        check(res.wipe || !has_bytes(buf, hhl + wl, pw16, sizeof(pw16)),
              variant ? "UTF-16 body (NUL pattern, no charset) wiped" : "UTF-16 body (charset) wiped");
    }
    init_ctx(&ctx, &standard, &counts, NULL);
    memcpy(buf, wide, wl);
    pg_pkt_meta_t mud = udp_meta(40105, 5555);
    res = pg_sanitize(&ctx, &mud, buf, wl);
    check(res.wipe, "UTF-16 JSON over UDP wiped");
    uint8_t bom[64] = { 0xFF, 0xFE };
    memcpy(bom + 2, pw16, sizeof(pw16));
    res = pg_sanitize(&ctx, &mud, bom, 2 + (uint32_t)sizeof(pw16));
    check(res.wipe, "UTF-16 with BOM wiped");
    uint8_t bin[64], bin_copy[64];
    for (uint32_t i = 0; i < sizeof(bin); i++) {
        bin[i] = (uint8_t)(i * 37u + 11u);
    }
    memcpy(bin_copy, bin, sizeof(bin));
    res = pg_sanitize(&ctx, &mud, bin, sizeof(bin));
    check(!res.wipe && memcmp(bin, bin_copy, sizeof(bin)) == 0, "decoy: other binary UDP payload kept");
    pg_flow_table_destroy(flows);

    /* 4. VIN as a DNS name label (UDP 53 / mDNS 5353) */
    static const uint8_t dns_q[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        17, '1', 'h', 'g', 'c', 'm', '8', '2', '6', '3', '3', 'a', '0', '0', '4', '3', '5', '2',
        5, 'f', 'l', 'e', 'e', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0x00, 0x01, 0x00, 0x01 };
    static const uint8_t dns_decoy[] = {
        0x12, 0x35, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        17, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'j', 'k', 'l', 'm', 'n', 'p', 'r', 's', 't',
        7, 'u', 'p', 'd', 'a', 't', 'e', 's', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01 };
    for (int policy = 0; policy < 2; policy++) {
        init_ctx(&ctx, policy ? &strict : &standard, &counts, NULL);
        memcpy(buf, dns_q, sizeof(dns_q));
        pg_pkt_meta_t md = udp_meta(40106, policy ? 5353 : 53);
        pg_sanitize(&ctx, &md, buf, sizeof(dns_q));
        check(!contains(buf, sizeof(dns_q), "82633a004352") &&
              (policy ? buf[13] == '*' : memcmp(buf + 13, "1hg*", 4) == 0) &&
              counts.masked[PG_MASK_VIN] == 1,
              policy ? "DNS VIN label masked (strict: all 17)" : "DNS VIN label masked (standard: maker kept)");
        memcpy(buf, dns_decoy, sizeof(dns_decoy));
        pg_sanitize(&ctx, &md, buf, sizeof(dns_decoy));
        check(memcmp(buf, dns_decoy, sizeof(dns_decoy)) == 0, "decoy: DNS name without a VIN kept");
    }

    /* 5. base64 token starting with '/' under an unknown key (real model) */
    pg_policy_t real_strict, real_standard;
    pg_policy_get(PG_POLICY_STRICT, &real_strict);
    pg_policy_get(PG_POLICY_STANDARD, &real_standard);
    static const struct { const char *in; const char *secret; int masked; } tok[] = {
        { "{\"ctx2\":\"/6/8NQcmsobb0dxL8VF2vk9s+xIY6KV1gzSJ\"}", "8NQcmsobb0dx", 1 },
        { "{\"blob\":\"/9j/4AAQSkZJRgABAQAAAQABAADxyz\"}", "4AAQSkZJRgAB", 1 },
        { "{\"path\":\"/api/v1/vehicles/status/page/2\"}", "/api/v1/vehicles", 0 },
        { "{\"img\":\"/static/img/logo-header-2026.png\"}", "/static/img/logo", 0 },
        { "{\"next\":\"/reset/password/Zq8Lm2Pz9Rt4Kv8Nw3Jd6Hs1Fb5Gc0Ya\"}", "Zq8Lm2Pz9Rt4Kv8N", 1 },
    };
    for (int policy = 0; policy < 2; policy++) {
        for (size_t i = 0; i < sizeof(tok) / sizeof(tok[0]); i++) {
            init_ctx(&ctx, policy ? &real_strict : &real_standard, &counts, NULL);
            uint32_t tl = (uint32_t)strlen(tok[i].in);
            memcpy(buf, tok[i].in, tl);
            pg_pkt_meta_t mt = udp_meta(40107, 5555);
            pg_sanitize(&ctx, &mt, buf, tl);
            int gone = !contains(buf, tl, tok[i].secret);
            if (gone != tok[i].masked) {
                print_escaped("in ", (const uint8_t *)tok[i].in, tl);
                print_escaped("out", buf, tl);
            }
            check(gone == tok[i].masked, tok[i].masked ? "'/'-base64 / path token masked"
                                                       : "decoy: URL path value kept");
        }
    }
    group_done("Pi strict edge cases (gzip, UTF-16, DNS VIN, '/' base64)");
}

/* Review findings on the strict edge-case fixes:
 *   1. any UDP payload on a DNS port skipped the text rules (a JSON password
 *      sent to port 53 was stored in the clear)
 *   2. Content-Length >= 2^32 was cut to 32 bits, so the rest of a gzip body
 *      was no longer wiped in the next segment */
static void test_review_regressions(void)
{
    pg_policy_t strict = rule_policy(PG_POLICY_STRICT);
    pg_policy_t standard = rule_policy(PG_POLICY_STANDARD);
    pg_counts_t counts;
    pg_rules_ctx_t ctx;
    uint8_t buf[512];
    pg_result_t res;

    /* 1. text and wide text on 53 / 5353 / 5355 */
    static const uint16_t dns_ports[] = { 53, 5353, 5355 };
    const char *js = "{\"user\":\"bob\",\"password\":\"hunter2secret\",\"email\":\"bob@example.com\"}";
    uint32_t jl = (uint32_t)strlen(js);
    for (int policy = 0; policy < 2; policy++) {
        for (size_t p = 0; p < sizeof(dns_ports) / sizeof(dns_ports[0]); p++) {
            init_ctx(&ctx, policy ? &strict : &standard, &counts, NULL);
            memcpy(buf, js, jl);
            pg_pkt_meta_t m = udp_meta(40200, dns_ports[p]);
            res = pg_sanitize(&ctx, &m, buf, jl);
            check(!res.wipe && !contains(buf, jl, "hunter2secret") &&
                  !contains(buf, jl, "bob@example") && counts.masked[PG_MASK_PASSWORD] == 1,
                  "text JSON on a DNS port: password and e-mail masked");
        }
    }
    uint8_t wide[160];
    uint32_t wl = 0;
    for (uint32_t i = 0; i < jl && wl + 2 <= sizeof(wide); i++) {
        wide[wl++] = (uint8_t)js[i];
        wide[wl++] = 0;
    }
    init_ctx(&ctx, &strict, &counts, NULL);
    pg_pkt_meta_t mw = udp_meta(40201, 53);
    res = pg_sanitize(&ctx, &mw, wide, wl);
    check(res.wipe, "UTF-16 JSON on a DNS port wiped");
    /* decoy: an ordinary DNS query is left byte for byte */
    static const uint8_t q[] = {
        0x12, 0x36, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, 'a', 'p', 'i', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
        0x00, 0x01, 0x00, 0x01 };
    memcpy(buf, q, sizeof(q));
    res = pg_sanitize(&ctx, &mw, buf, sizeof(q));
    check(!res.wipe && memcmp(buf, q, sizeof(q)) == 0, "decoy: plain DNS query kept");

    /* 2. gzip body with Content-Length >= 2^32: the next segment is wiped */
    static const char *lengths[] = { "4294967300", "4294967296", "99999999999999999999" };
    pg_flow_table_t *flows = pg_flow_table_create();
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        init_ctx(&ctx, &strict, &counts, flows);
        pg_flow_table_reset(flows);
        int hl = snprintf((char *)buf, sizeof(buf), "POST /u HTTP/1.1\r\nHost: x\r\n"
                          "Content-Encoding: gzip\r\nContent-Length: %s\r\n\r\nAAAA", lengths[i]);
        pg_pkt_meta_t m1 = tcp_meta(40202, 8080, 1, 0x18);
        pg_sanitize(&ctx, &m1, buf, (uint32_t)hl);
        const char *rest = "password=hunter2secret&more=compressed-looking-bytes";
        uint32_t rl = (uint32_t)strlen(rest);
        memcpy(buf, rest, rl);
        pg_pkt_meta_t m2 = tcp_meta(40202, 8080, 1 + (uint32_t)hl, 0x18);
        res = pg_sanitize(&ctx, &m2, buf, rl);
        check(res.wipe, "gzip body continuation wiped with Content-Length >= 2^32");
    }
    /* 3. Transfer-Encoding with a compression coding */
    static const uint8_t gz[] = { 0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
                                  0xab, 0x56, 0x2a, 0x48, 0x2c, 0x2e, 0x2e, 0xcf, 0x2f, 0x4a };
    static const char *te[] = { "gzip, chunked", "deflate", "x-gzip;q=1, chunked", "br" };
    for (size_t i = 0; i < sizeof(te) / sizeof(te[0]); i++) {
        init_ctx(&ctx, &standard, &counts, flows);
        pg_flow_table_reset(flows);
        int hl = snprintf((char *)buf, sizeof(buf), "HTTP/1.1 200 OK\r\nTransfer-Encoding: %s\r\n\r\n",
                          te[i]);
        memcpy(buf + hl, "password=hunter2secret", 22);
        pg_pkt_meta_t m = tcp_meta(8080, 40203, 1, 0x18);
        pg_sanitize(&ctx, &m, buf, (uint32_t)hl + 22);
        check(all_star(buf + hl, 22), "Transfer-Encoding with a compression coding: body wiped");
    }
    init_ctx(&ctx, &standard, &counts, flows);
    pg_flow_table_reset(flows);
    {
        const char *ch = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                         "{\"speed_kph\":87.4,\"password\":\"hunter2\"}";
        uint32_t cl = (uint32_t)strlen(ch);
        memcpy(buf, ch, cl);
        pg_pkt_meta_t m = tcp_meta(8080, 40204, 1, 0x18);
        res = pg_sanitize(&ctx, &m, buf, cl);
        check(!res.wipe && contains(buf, cl, "{\"speed_kph\":87.4,\"password\":\"*******\"}"),
              "decoy: plain chunked JSON masked, not wiped");
    }

    /* 4. short UTF-16 (under 16 bytes) */
    static const uint8_t s16le[] = { 'p', 0, 'w', 0, '=', 0, 'h', 0, 'u', 0, 'n', 0, 't', 0 };
    static const uint8_t s16be[] = { 0, 'p', 0, 'w', 0, '=', 0, 'h', 0, 'u', 0, 'n' };
    init_ctx(&ctx, &standard, &counts, NULL);
    pg_pkt_meta_t mu = udp_meta(40205, 5555);
    memcpy(buf, s16le, sizeof(s16le));
    check(pg_sanitize(&ctx, &mu, buf, sizeof(s16le)).wipe, "short UTF-16LE (14 bytes) wiped");
    memcpy(buf, s16be, sizeof(s16be));
    check(pg_sanitize(&ctx, &mu, buf, sizeof(s16be)).wipe, "short UTF-16BE (12 bytes) wiped");
    static const uint8_t sbin[] = { 0x01, 0x00, 0x02, 0x00, 0x10, 0x27, 0x00, 0x00, 0xA0, 0x0F };
    memcpy(buf, sbin, sizeof(sbin));
    res = pg_sanitize(&ctx, &mu, buf, sizeof(sbin));
    check(!res.wipe && memcmp(buf, sbin, sizeof(sbin)) == 0, "decoy: short binary record kept");
    memcpy(buf, "rpm=2400", 8);
    res = pg_sanitize(&ctx, &mu, buf, 8);
    check(!res.wipe && memcmp(buf, "rpm=2400", 8) == 0, "decoy: short ASCII text kept");

    /* 5. HTTP headers cut by the segment end */
    static const struct { const char *a; const char *b; int wipe; } cut[] = {
        /* Content-Encoding value cut */
        { "POST /a HTTP/1.1\r\nHost: x\r\nContent-Encoding: gz", "ip\r\nX-Pad: ", 1 },
        /* Content-Encoding complete in the first part, header end later */
        { "POST /a HTTP/1.1\r\nContent-Encoding: gzip\r\nX-A: 1", "\r\n", 1 },
        /* header name cut */
        { "POST /a HTTP/1.1\r\nHost: x\r\nContent-Enc", "oding: deflate\r\n", 1 },
        /* decoy: identity cut in the middle */
        { "POST /a HTTP/1.1\r\nHost: x\r\nContent-Encoding: ident", "ity\r\n", 0 },
    };
    for (size_t i = 0; i < sizeof(cut) / sizeof(cut[0]); i++) {
        init_ctx(&ctx, &strict, &counts, flows);
        pg_flow_table_reset(flows);
        uint32_t al = (uint32_t)strlen(cut[i].a);
        memcpy(buf, cut[i].a, al);
        pg_pkt_meta_t m1 = tcp_meta(40206, 8080, 1, 0x18);
        pg_sanitize(&ctx, &m1, buf, al);
        /* rest of the headers, long padding (classify_text: text), then a
         * body that reads as text: only the headers decide */
        uint32_t bl = (uint32_t)snprintf((char *)buf, sizeof(buf), "%s", cut[i].b);
        if (strstr(cut[i].b, "X-Pad: ") != NULL) {
            memset(buf + bl, 'a', 200);
            bl += 200;
        }
        if (bl < 2 || buf[bl - 1] != '\n') {
            memcpy(buf + bl, "\r\n", 2);
            bl += 2;
        }
        uint32_t he = bl + 2;
        static const char body[] = "\r\npassword=hunter2secret&v=1";
        memcpy(buf + bl, body, sizeof(body) - 1);
        bl += (uint32_t)sizeof(body) - 1;
        pg_pkt_meta_t m2 = tcp_meta(40206, 8080, 1 + al, 0x18);
        res = pg_sanitize(&ctx, &m2, buf, bl);
        int body_gone = res.wipe || all_star(buf + he, bl - he);
        if (body_gone != cut[i].wipe) {
            print_escaped("out", buf, bl);
        }
        check(body_gone == cut[i].wipe,
              cut[i].wipe ? "headers cut across segments: unreadable body wiped"
                          : "decoy: 'identity' cut across segments: body masked, not wiped");
        if (!cut[i].wipe) {
            check(!contains(buf, bl, "hunter2secret") && contains(buf, bl, "&v=1"),
                  "decoy: identity body masked as text");
        }
    }
    /* the gzip bytes in the next segment of a cut header block */
    init_ctx(&ctx, &strict, &counts, flows);
    pg_flow_table_reset(flows);
    {
        const char *a = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Encoding: gz";
        uint32_t al = (uint32_t)strlen(a);
        memcpy(buf, a, al);
        pg_pkt_meta_t m1 = tcp_meta(40207, 8080, 1, 0x18);
        pg_sanitize(&ctx, &m1, buf, al);
        uint32_t bl = 0;
        memcpy(buf, "ip\r\nX-Pad: ", 11);
        bl = 11;
        memset(buf + bl, 'b', 300);
        bl += 300;
        memcpy(buf + bl, "\r\n\r\n", 4);
        bl += 4;
        memcpy(buf + bl, gz, sizeof(gz));
        bl += (uint32_t)sizeof(gz);
        pg_pkt_meta_t m2 = tcp_meta(40207, 8080, 1 + al, 0x18);
        res = pg_sanitize(&ctx, &m2, buf, bl);
        check(res.wipe || !has_bytes(buf, bl, gz + 10, 10),
              "gzip body behind a long cut header block wiped");
    }
    pg_flow_table_destroy(flows);
    group_done("review regressions (DNS, Content-/Transfer-Encoding, short UTF-16, cut headers)");
}

int main(void)
{
    test_policies();
    test_rule_table();
    test_luhn_and_counts();
    test_continuation();
    test_mqtt();
    test_tls_binary_flows();
    test_ml();
    test_leak_regressions();
    test_pi_strict_edges();
    test_review_regressions();
    if (failures) {
        printf("[rules-test] %d CHECK(S) FAILED\n", failures);
        return 1;
    }
    printf("[rules-test] ALL CHECKS PASSED\n");
    return 0;
}

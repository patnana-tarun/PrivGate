/*
 * test_can.c  -  Linux test of the PrivGate CAN path
 *
 *   1. record header: build / parse, every malformed case
 *   2. helpers: e7 quantization, J1939 PGN
 *   3. ISO-TP: OBD-II and UDS VIN (classic, FD, 29-bit) per policy,
 *      orphan / out-of-sequence / late Consecutive Frames, seed / key
 *   4. J1939: Vehicle Position per policy, TP.BAM VIN and driver id
 *   5. per-id rules: built-ins, rules text parser, strict allow-list
 *   6. MCP2515 bit timing + RX buffer decoding (capture_mcp2515.c's math)
 *   7. slcan line parser + record builder (capture_can.c)
 *   8. fuzz: random records never grow, never change the 8-byte header,
 *      never read or write outside the record (run under ASan in CI)
 * Prints "[can-test] ... OK" lines and "ALL CHECKS PASSED".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/pg_can.h"
#include "../pkt_gateway/src/capture.h"
#include "../pkt_gateway/src/mcp2515.h"

static int failures, group_fail;

static void check(int condition, const char *what)
{
    if (!condition) {
        printf("[can-test] FAIL: %s\n", what);
        failures++;
        group_fail++;
    }
}

static void group_done(const char *name)
{
    printf("[can-test] %-56s %s\n", name, group_fail ? "FAIL" : "OK");
    group_fail = 0;
}

static const char VIN[] = "ZQXAB12CD3E456789";

/* Build a classic (16-byte) or FD (72-byte) record. Returns its length. */
static uint32_t rec(uint8_t *out, uint32_t id, int ext, const void *data, uint8_t len, int fd)
{
    uint32_t size = fd ? PG_CAN_FD_MTU : PG_CAN_MTU;
    memset(out, 0, size);
    pg_can_put_header(out, id, ext, 0, 0, len, fd ? PG_CANFD_FDF : 0);
    memcpy(out + 8, data, len);
    return size;
}

typedef struct {
    pg_can_state_t *st;
    pg_policy_t     pol;
    pg_counts_t     counts;
    pg_can_counts_t can;
} env_t;

static void env_init(env_t *e, pg_policy_id_t id)
{
    memset(e, 0, sizeof(*e));
    e->st = pg_can_state_create();
    pg_policy_get(id, &e->pol);
}

static pg_can_result_t run(env_t *e, uint8_t *r, uint32_t n, uint64_t ts)
{
    return pg_can_sanitize(e->st, &e->pol, &e->counts, &e->can, r, n, ts);
}

static int contains(const uint8_t *hay, uint32_t n, const char *needle)
{
    size_t m = strlen(needle);
    for (uint32_t k = 0; k + m <= n; k++) {
        if (memcmp(hay + k, needle, m) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ----------------------------------------------------------- 1. header -- */
static void test_header(void)
{
    uint8_t r[80];
    pg_can_hdr_t h;
    rec(r, 0x7E8, 0, "\x10\x14", 2, 0);
    check(pg_can_parse(r, 16, &h) == 0 && h.id == 0x7E8 && !h.ext && h.len == 2 && !h.fd,
          "classic header");
    check(r[0] == 0 && r[1] == 0 && r[2] == 0x07 && r[3] == 0xE8, "id is big-endian");
    rec(r, 0x18FEF328, 1, "12345678", 8, 0);
    check(pg_can_parse(r, 16, &h) == 0 && h.ext && h.id == 0x18FEF328 && r[0] == 0x98,
          "29-bit header with EFF flag");
    rec(r, 0x123, 0, "0123456789AB", 12, 1);
    check(pg_can_parse(r, 72, &h) == 0 && h.fd && h.len == 12, "CAN FD header");
    check(pg_can_parse(r, 7, &h) != 0, "shorter than 8: malformed");
    rec(r, 0x123, 0, "x", 1, 0);  r[4] = 12;
    check(pg_can_parse(r, 16, &h) != 0, "len 12 without FDF: malformed");
    rec(r, 0x123, 1 == 0, "x", 1, 1);  r[4] = 9;
    check(pg_can_parse(r, 72, &h) != 0, "FD len 9: malformed");
    rec(r, 0x123, 0, "x", 1, 0);  r[6] = 1;
    check(pg_can_parse(r, 16, &h) != 0, "reserved byte: malformed");
    rec(r, 0x123, 0, "x", 1, 0);  r[4] = 0x88;
    check(pg_can_parse(r, 16, &h) != 0, "CAN XL flag: malformed");
    rec(r, 0x123, 0, "12345678", 8, 0);
    check(pg_can_parse(r, 14, &h) != 0, "record shorter than len: malformed");
    rec(r, 0x123, 0, "x", 1, 0);  r[1] = 0x10;
    check(pg_can_parse(r, 16, &h) != 0, "11-bit id with high bits: malformed");

    env_t e;
    env_init(&e, PG_POLICY_LENIENT);
    rec(r, 0x5A1, 0, "ABCDEFGH", 8, 0);  r[4] = 12;          /* bad record   */
    pg_can_result_t res = run(&e, r, 16, 0);
    check(res.wiped && r[2] == 0x05 && r[3] == 0xA1 && r[4] == 12 && !contains(r, 16, "ABC"),
          "malformed: header kept, data wiped");
    rec(r, 0x0C4, 0, "\x01\x02", 2, 0);
    r[12] = 0x77;                                             /* padding junk */
    run(&e, r, 16, 0);
    check(r[8] == 1 && r[9] == 2 && r[12] == 0, "bytes after len zeroed");
    pg_can_state_destroy(e.st);
    group_done("record header, malformed records");
}

/* ---------------------------------------------------------- 2. helpers -- */
static void test_helpers(void)
{
    check(pg_can_quantize_e7(481371543, 2) == 481300000, "e7 2 decimals");
    check(pg_can_quantize_e7(481371543, 3) == 481370000, "e7 3 decimals");
    check(pg_can_quantize_e7(-1224194157, 2) == -1224100000, "e7 negative toward zero");
    check(pg_can_quantize_e7(481371543, -1) == 0, "e7 mask all");
    check(pg_can_quantize_e7(481371543, 7) == 481371543, "e7 7 decimals unchanged");
    check(pg_can_j1939_pgn(0x18FEF328) == 0xFEF3, "PGN PDU2");
    check(pg_can_j1939_pgn(0x1CECFF28) == 0xEC00, "PGN PDU1 TP.CM");
    check(pg_can_j1939_pgn(0x18DAF110) == 0xDA00, "PGN PDU1 diag");
    check(strcmp(pg_can_kind_name(PG_CAN_KIND_ISOTP), "ISO-TP") == 0, "kind names");
    group_done("e7 quantization, J1939 PGN, names");
}

/* ----------------------------------------------------------- 3. ISO-TP -- */
/* OBD-II 49 02 01 + VIN as FF + 2 CFs on 0x7E8, after the request. */
static void obd_vin_frames(uint8_t f[3][16])
{
    uint8_t msg[20] = { 0x49, 0x02, 0x01 };
    memcpy(msg + 3, VIN, 17);
    uint8_t ff[8] = { 0x10, 20 }, c1[8] = { 0x21 }, c2[8] = { 0x22 };
    memcpy(ff + 2, msg, 6);
    memcpy(c1 + 1, msg + 6, 7);
    memcpy(c2 + 1, msg + 13, 7);
    rec(f[0], 0x7E8, 0, ff, 8, 0);
    rec(f[1], 0x7E8, 0, c1, 8, 0);
    rec(f[2], 0x7E8, 0, c2, 8, 0);
}

static void test_isotp(void)
{
    uint8_t f[3][16];
    env_t e;
    /* standard: WMI in the FF stays, the 14 other characters are masked */
    env_init(&e, PG_POLICY_STANDARD);
    obd_vin_frames(f);
    for (int k = 0; k < 3; k++) run(&e, f[k], 16, (uint64_t)k * 1000000u);
    check(contains(f[0], 16, "ZQX"), "standard: WMI kept in FF");
    check(f[1][9] == '*' && f[1][15] == '*' && f[2][9] == '*' && f[2][15] == '*',
          "standard: CF bytes masked");
    check(f[1][8] == 0x21 && f[2][8] == 0x22, "PCI bytes kept");
    check(!contains(f[1], 16, "CD3") && !contains(f[2], 16, "789"), "no VIN tail left");
    check(e.counts.masked[PG_MASK_VIN] == 1 && e.can.isotp_msgs == 1, "VIN counted once");
    pg_can_state_destroy(e.st);
    /* strict: the WMI goes too */
    env_init(&e, PG_POLICY_STRICT);
    obd_vin_frames(f);
    for (int k = 0; k < 3; k++) run(&e, f[k], 16, 0);
    check(!contains(f[0], 16, "ZQX") && f[0][13] == '*' && f[0][15] == '*', "strict: WMI masked");
    pg_can_state_destroy(e.st);

    /* orphan CF, out-of-sequence CF, late CF: data wiped (fail closed) */
    env_init(&e, PG_POLICY_LENIENT);
    obd_vin_frames(f);
    pg_can_result_t res = run(&e, f[2], 16, 0);
    check(res.wiped && f[2][8] == 0x22 && f[2][9] == 0 && f[2][15] == 0, "orphan CF wiped");
    obd_vin_frames(f);
    run(&e, f[0], 16, 0);
    res = run(&e, f[2], 16, 1);                             /* SN 2, 1 due  */
    check(res.wiped && f[2][9] == 0, "out-of-sequence CF wiped");
    res = run(&e, f[1], 16, 2);
    check(res.wiped && f[1][9] == 0, "flow stays broken until the next FF");
    obd_vin_frames(f);
    run(&e, f[0], 16, 0);
    res = run(&e, f[1], 16, 2000000000ull);                 /* 2 s later    */
    check(res.wiped && f[1][9] == 0, "late CF (N_Cr) wiped");
    check(e.can.isotp_errors == 4, "ISO-TP errors counted (every wiped CF)");
    pg_can_state_destroy(e.st);

    /* UDS 62 F1 90 as one CAN FD single frame (escape length), 29-bit id */
    env_init(&e, PG_POLICY_STANDARD);
    uint8_t r[80], sf[24] = { 0x00, 20, 0x62, 0xF1, 0x90 };
    memcpy(sf + 5, VIN, 17);
    rec(r, 0x18DAF110, 1, sf, 24, 1);
    run(&e, r, 72, 0);
    check(contains(r, 72, "ZQX") && !contains(r, 72, "AB12") && r[8 + 8] == '*',
          "UDS VIN in CAN FD single frame, 29-bit");
    /* UDS 2E F1 90 (write VIN) from the tester is masked too */
    uint8_t ff[8] = { 0x10, 20, 0x2E, 0xF1, 0x90, 'Z', 'Q', 'X' }, c1[8] = { 0x21 };
    memcpy(c1 + 1, VIN + 3, 7);
    uint8_t a[16], b[16];
    rec(a, 0x7E0, 0, ff, 8, 0);
    rec(b, 0x7E0, 0, c1, 8, 0);
    run(&e, a, 16, 0);
    run(&e, b, 16, 0);
    check(!contains(b, 16, "AB12") && b[9] == '*', "UDS 2E F1 90 write masked");
    /* SecurityAccess: seed (67 01) and key (27 02) zeroed, any policy */
    uint8_t seed[8] = { 0x06, 0x67, 0x01, 0xDE, 0xAD, 0xBE, 0xEF, 0xAA };
    uint8_t key[8]  = { 0x06, 0x27, 0x02, 0x12, 0x34, 0x56, 0x78, 0xAA };
    rec(a, 0x7E8, 0, seed, 8, 0);
    rec(b, 0x7E0, 0, key, 8, 0);
    run(&e, a, 16, 0);
    run(&e, b, 16, 0);
    check(a[11] == 0 && a[14] == 0 && a[9] == 0x67 && a[15] == 0xAA, "seed zeroed, padding kept");
    check(b[11] == 0 && b[14] == 0 && b[9] == 0x27, "key zeroed");
    check(e.counts.masked[PG_MASK_TOKEN] == 2, "seed + key counted as tokens");
    /* other DIDs pass */
    uint8_t sw[8] = { 0x06, 0x62, 0xF1, 0x95, 'S', 'W', '4', 0xAA };
    rec(a, 0x7E8, 0, sw, 8, 0);
    run(&e, a, 16, 0);
    check(contains(a, 16, "SW4"), "UDS F195 software version kept");
    pg_can_state_destroy(e.st);
    group_done("ISO-TP: OBD/UDS VIN, FD, 29-bit, orphan/seq/late, seed/key");
}

/* ------------------------------------------------------------ 4. J1939 -- */
static void test_j1939(void)
{
    uint8_t r[16];
    uint32_t lat = (uint32_t)(481371543 + 2100000000u), lon = (uint32_t)(115754821 + 2100000000u);
    uint8_t vp[8];
    for (int k = 0; k < 4; k++) {
        vp[k] = (uint8_t)(lat >> (8 * k));
        vp[4 + k] = (uint8_t)(lon >> (8 * k));
    }
    struct { pg_policy_id_t pol; uint32_t want_lat; } cases[] = {
        { PG_POLICY_LENIENT,  481370000u + 2100000000u },
        { PG_POLICY_STANDARD, 481300000u + 2100000000u },
        { PG_POLICY_STRICT,   0xFFFFFFFFu },
    };
    for (int c = 0; c < 3; c++) {
        env_t e;
        env_init(&e, cases[c].pol);
        rec(r, 0x18FEF328, 1, vp, 8, 0);
        run(&e, r, 16, 0);
        uint32_t got = (uint32_t)r[8] | ((uint32_t)r[9] << 8) | ((uint32_t)r[10] << 16) |
                       ((uint32_t)r[11] << 24);
        check(got == cases[c].want_lat, "J1939 vehicle position per policy");
        check(e.counts.masked[PG_MASK_GPS] == 2, "lat + lon counted");
        pg_can_state_destroy(e.st);
    }
    /* TP.BAM with the VIN (PGN 65260) and a driver id (PGN 65131) */
    env_t e;
    env_init(&e, PG_POLICY_STANDARD);
    uint8_t cm[8] = { 0x20, 18, 0, 3, 0xFF, 0xEC, 0xFE, 0x00 };
    uint8_t payload[21];
    memcpy(payload, VIN, 17);
    payload[17] = '*';
    memset(payload + 18, 0xFF, 3);
    uint8_t dt[3][16];
    rec(r, 0x1CECFF28, 1, cm, 8, 0);
    run(&e, r, 16, 0);
    for (int k = 0; k < 3; k++) {
        uint8_t d[8] = { (uint8_t)(k + 1) };
        memcpy(d + 1, payload + 7 * k, 7);
        rec(dt[k], 0x1CEBFF28, 1, d, 8, 0);
        run(&e, dt[k], 16, 0);
    }
    check(contains(dt[0], 16, "ZQX") && dt[0][12] == '*' && dt[1][9] == '*' && dt[2][10] == '*',
          "BAM VIN masked, WMI kept");
    check(dt[2][12] == '*' && dt[2][13] == 0xFF && dt[2][15] == 0xFF, "VIN delimiter and padding kept");
    check(e.counts.masked[PG_MASK_VIN] == 1 && e.can.j1939_tp_msgs == 1, "BAM VIN counted");
    uint8_t cm2[8] = { 0x20, 9, 0, 2, 0xFF, 0x6B, 0xFE, 0x00 };
    uint8_t d1[8] = { 1, 'N', 'W', 'D', 'R', 'V', '-', '7' }, d2[8] = { 2, '1', '*', 0xFF };
    uint8_t x[16], y[16];
    rec(r, 0x1CECFF28, 1, cm2, 8, 0);
    run(&e, r, 16, 0);
    rec(x, 0x1CEBFF28, 1, d1, 8, 0);
    rec(y, 0x1CEBFF28, 1, d2, 8, 0);
    run(&e, x, 16, 0);
    run(&e, y, 16, 0);
    check(!contains(x, 16, "NWDRV") && x[9] == '*' && y[9] == '*', "BAM driver id masked");
    /* TP.DT without its TP.CM: wiped */
    rec(x, 0x1CEBFF28, 1, d1, 8, 0);
    pg_can_result_t res = run(&e, x, 16, 0);
    check(res.wiped && x[9] == 0 && x[8] == 1, "orphan TP.DT wiped");
    pg_can_state_destroy(e.st);
    group_done("J1939: position per policy, BAM VIN / driver id, orphan DT");
}

/* ------------------------------------------------------------ 5. rules -- */
static void test_rules(void)
{
    env_t e;
    uint8_t r[16];
    env_init(&e, PG_POLICY_STANDARD);
    check(pg_can_rule_count(e.st) == 4, "4 built-in bench rules");
    int32_t gps[2] = { 481371543, 115754821 };
    rec(r, 0x3E8, 0, gps, 8, 0);                     /* little-endian host  */
    run(&e, r, 16, 0);
    int32_t lat;
    memcpy(&lat, r + 8, 4);
    check(lat == 481300000, "0x3E8 gps_e7 rule (standard: 2 decimals)");
    rec(r, 0x5A0, 0, "D1234567", 8, 0);
    run(&e, r, 16, 0);
    check(memcmp(r + 8, "********", 8) == 0, "0x5A0 driver card masked");
    rec(r, 0x1A0, 0, "HVAC=ON ", 8, 0);
    run(&e, r, 16, 0);
    check(memcmp(r + 8, "HVAC=ON ", 8) == 0, "standard: unknown id kept");
    pg_can_state_destroy(e.st);

    env_init(&e, PG_POLICY_STRICT);
    rec(r, 0x1A0, 0, "HVAC=ON ", 8, 0);
    pg_can_result_t res = run(&e, r, 16, 0);
    check(res.wiped && r[8] == 0 && e.can.unknown_wiped == 1, "strict: unknown id wiped");
    rec(r, 0x0C4, 0, "\x24\x22\x66\x08", 4, 0);
    run(&e, r, 16, 0);
    check(r[8] == 0x24 && r[11] == 0x08, "strict: safe id kept");
    check(pg_can_rules_parse(e.st, "# bench\n0x1A0 safe\n0x18FF0000 ext token 2 4\n"
                                   "0x200 id 1\n0x201 std wipe  # comment\n") == 4,
          "rules text parsed");
    rec(r, 0x1A0, 0, "HVAC=ON ", 8, 0);
    run(&e, r, 16, 0);
    check(memcmp(r + 8, "HVAC=ON ", 8) == 0, "strict: id made safe by a rule");
    rec(r, 0x18FF0000, 1, "ABCDEFGH", 8, 0);
    run(&e, r, 16, 0);
    check(memcmp(r + 8, "AB\0\0\0\0GH", 8) == 0, "token rule: bytes 2..5 zeroed");
    rec(r, 0x200, 0, "ABCDEFGH", 8, 0);
    run(&e, r, 16, 0);
    check(memcmp(r + 8, "A*******", 8) == 0, "id rule from byte 1 to the end");
    check(pg_can_rules_parse(e.st, "0x300 safe\nnot a rule\n") == -2, "bad line number reported");
    check(pg_can_rules_parse(e.st, "0x800 std safe\n") == -1, "11-bit id > 0x7FF refused");
    check(pg_can_rules_parse(e.st, "0x300 id 64\n") == -1, "start >= 64 refused");
    pg_can_rules_clear(e.st);
    check(pg_can_rule_count(e.st) == 0, "rules cleared");
    pg_can_state_destroy(e.st);
    group_done("per-id rules, rules text, strict allow-list");
}

/* ----------------------------------------------------------- 6. MCP2515 -- */
static void test_mcp2515(void)
{
    struct { uint32_t osc, rate; uint8_t c1, c2, c3; } known[] = {
        { 16000000, 500000,  0x00, 0xAC, 0x03 },
        { 16000000, 250000,  0x01, 0xAC, 0x03 },
        { 16000000, 125000,  0x03, 0xAC, 0x03 },
        { 16000000, 1000000, 0x00, 0x91, 0x01 },
        {  8000000, 500000,  0x00, 0x91, 0x01 },
        { 12000000, 500000,  0x00, 0x9B, 0x02 },
    };
    for (unsigned k = 0; k < sizeof(known) / sizeof(known[0]); k++) {
        uint8_t cnf[3];
        unsigned sp;
        int ok = mcp2515_bit_timing(known[k].osc, known[k].rate, cnf, &sp) == 0;
        check(ok && cnf[0] == known[k].c1 && cnf[1] == known[k].c2 && cnf[2] == known[k].c3,
              "known CNF1..3 values");
        check(ok && sp >= 70 && sp <= 85, "sample point 70..85 %");
    }
    /* every rate the function accepts really is that rate */
    static const uint32_t oscs[] = { 8000000, 10000000, 12000000, 16000000, 20000000 };
    static const uint32_t rates[] = { 10000, 20000, 50000, 83333, 100000, 125000, 250000,
                                      500000, 800000, 1000000 };
    int accepted = 0;
    for (unsigned o = 0; o < 5; o++) {
        for (unsigned b = 0; b < 10; b++) {
            uint8_t cnf[3];
            if (mcp2515_bit_timing(oscs[o], rates[b], cnf, NULL) != 0) {
                continue;
            }
            accepted++;
            unsigned brp = cnf[0] & 0x3Fu;
            unsigned n = 1u + ((cnf[1] & 7u) + 1u) + (((cnf[1] >> 3) & 7u) + 1u) + ((cnf[2] & 7u) + 1u);
            check(2u * (brp + 1u) * n * rates[b] == oscs[o], "CNF gives the exact rate");
            check((cnf[1] & 0x80u) && ((cnf[2] & 7u) + 1u) >= 2u, "BTLMODE set, PS2 >= 2");
        }
    }
    check(accepted >= 30, "most common rates possible");
    uint8_t cnf[3];
    check(mcp2515_bit_timing(16000000, 700000, cnf, NULL) != 0, "impossible rate refused");

    uint8_t std_rx[13] = { 0xFD, 0x00, 0, 0, 8 };           /* 0x7E8         */
    uint8_t ext_rx[13] = { 0xC7, 0xEA, 0xF3, 0x28, 0x48 };  /* 0x18FEF328 R  */
    uint32_t id;
    int ext, rtr;
    uint8_t len;
    mcp2515_decode_rx(std_rx, &id, &ext, &rtr, &len);
    check(id == 0x7E8 && !ext && !rtr && len == 8, "decode 11-bit RX buffer");
    mcp2515_decode_rx(ext_rx, &id, &ext, &rtr, &len);
    check(id == 0x18FEF328 && ext && rtr && len == 8, "decode 29-bit remote RX buffer");
    group_done("MCP2515 bit timing, RX buffer decoding");
}

/* ------------------------------------------------------------ 7. slcan -- */
static void test_slcan(void)
{
    uint32_t id;
    int ext, rtr, fd;
    uint8_t data[64], len;
    const char *a = "t7E881014490201574E57";
    check(slcan_parse_line(a, strlen(a), &id, &ext, &rtr, &fd, data, &len) == 0 &&
          id == 0x7E8 && len == 8 && data[0] == 0x10 && data[7] == 0x57 && !ext && !fd,
          "slcan t frame");
    const char *b = "T18FEF3288AABBCCDD11223344";
    check(slcan_parse_line(b, strlen(b), &id, &ext, &rtr, &fd, data, &len) == 0 &&
          id == 0x18FEF328 && ext && len == 8 && data[0] == 0xAA, "slcan T frame");
    const char *c = "r0C48";
    check(slcan_parse_line(c, strlen(c), &id, &ext, &rtr, &fd, data, &len) == 0 && rtr && len == 8,
          "slcan remote frame");
    char d[80] = "d7E89";                                   /* DLC 9 = 12    */
    for (int k = 0; k < 12; k++) strcat(d, "41");
    check(slcan_parse_line(d, strlen(d), &id, &ext, &rtr, &fd, data, &len) == 0 && fd && len == 12,
          "slcan CAN FD frame");
    check(slcan_parse_line("t7E8", 4, &id, &ext, &rtr, &fd, data, &len) != 0, "missing DLC");
    check(slcan_parse_line("t7E8210", 7, &id, &ext, &rtr, &fd, data, &len) != 0, "short data");
    check(slcan_parse_line("t7E89", 5, &id, &ext, &rtr, &fd, data, &len) != 0, "classic DLC 9");
    check(slcan_parse_line("t8001", 5, &id, &ext, &rtr, &fd, data, &len) != 0, "11-bit id > 0x7FF");
    check(slcan_parse_line("x123", 4, &id, &ext, &rtr, &fd, data, &len) != 0, "unknown kind");

    uint8_t buf[80];
    cap_frame_t fr;
    check(can_make_record(buf, sizeof(buf), 0x7E8, 0, 0, data, 8, 0, &fr) == 0 &&
          fr.caplen == 16 && buf[2] == 0x07 && buf[3] == 0xE8, "classic record 16 bytes");
    check(can_make_record(buf, sizeof(buf), 0x123, 0, 0, data, 12, 1, &fr) == 0 &&
          fr.caplen == 72 && (buf[5] & PG_CANFD_FDF), "FD record 72 bytes");
    check(can_make_record(buf, 16, 0x123, 0, 0, data, 12, 1, &fr) != 0, "too small buffer");
    group_done("slcan parser, record builder");
}

/* ------------------------------------------------------------- 8. fuzz -- */
static uint32_t rng_state = 12345u;
static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static void test_fuzz(long iterations)
{
    pg_can_state_t *st = pg_can_state_create();
    pg_counts_t counts;
    pg_can_counts_t can;
    memset(&counts, 0, sizeof(counts));
    memset(&can, 0, sizeof(can));
    static const uint32_t ids[] = { 0x7E8, 0x7E0, 0x7DF, 0x3E8, 0x5A0, 0x0C4, 0x1A0,
                                    0x18DAF110, 0x1CECFF28, 0x1CEBFF28, 0x18FEF328 };
    for (long it = 0; it < iterations; it++) {
        pg_policy_t pol;
        pg_policy_get((pg_policy_id_t)(rnd() % 3u), &pol);
        uint32_t n = rnd() % 4u == 0 ? rnd() % 80u : (rnd() & 1u ? 16u : 72u);
        uint8_t *r = malloc(n ? n : 1);                     /* exact size: ASan */
        for (uint32_t k = 0; k < n; k++) {
            r[k] = (uint8_t)rnd();
        }
        if (n >= 8 && rnd() % 4u != 0) {                    /* mostly valid hdr */
            uint32_t id = ids[rnd() % (sizeof(ids) / sizeof(ids[0]))];
            int fd = n == 72;
            uint8_t len = fd ? (uint8_t)(rnd() % 65u) : (uint8_t)(rnd() % 9u);
            pg_can_put_header(r, id, id > 0x7FF, 0, 0, len, fd ? PG_CANFD_FDF : 0);
            if (n > 8 && rnd() % 3u == 0) {
                r[8] = (uint8_t)(0x10u * (rnd() % 4u) + (rnd() % 16u));   /* PCI  */
            }
        }
        uint8_t before[8];
        memcpy(before, r, n < 8 ? n : 8);
        pg_can_sanitize(st, &pol, &counts, &can, r, n, (uint64_t)it * 1000u);
        if (n >= 8 && memcmp(before, r, 8) != 0) {
            check(0, "fuzz: header changed");
            break;
        }
        free(r);
    }
    check(can.frames == (uint64_t)iterations || failures > 0, "fuzz: every record counted");
    pg_can_state_destroy(st);
    printf("[can-test] fuzz: %ld records, %llu malformed, %llu ISO-TP errors\n", iterations,
           (unsigned long long)can.malformed, (unsigned long long)can.isotp_errors);
    group_done("fuzz: header kept, length kept, no OOB");
}

#ifdef PG_LIBFUZZER
/* libFuzzer (CI): byte 0 policy, byte 1 time step, the rest is one record.
 * State persists between inputs, so ISO-TP / J1939 flows span inputs. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static pg_can_state_t *st;
    static pg_counts_t counts;
    static pg_can_counts_t can;
    static uint64_t ts;
    if (st == NULL) {
        st = pg_can_state_create();
    }
    if (size < 2 || size > 2 + 80) {
        return 0;
    }
    pg_policy_t pol;
    pg_policy_get((pg_policy_id_t)(data[0] % 3u), &pol);
    ts += (uint64_t)data[1] * 10000000ull;              /* 0 .. 2.55 s steps */
    uint32_t n = (uint32_t)(size - 2);
    uint8_t *r = malloc(n ? n : 1);
    memcpy(r, data + 2, n);
    pg_can_sanitize(st, &pol, &counts, &can, r, n, ts);
    if (n >= 8 && memcmp(r, data + 2, 8) != 0) {
        abort();                                        /* header changed */
    }
    free(r);
    return 0;
}
#else
int main(int argc, char **argv)
{
    long iterations = argc > 1 ? strtol(argv[1], NULL, 10) : 200000;
    test_header();
    test_helpers();
    test_isotp();
    test_j1939();
    test_rules();
    test_mcp2515();
    test_slcan();
    test_fuzz(iterations);
    if (failures) {
        printf("[can-test] %d CHECK(S) FAILED\n", failures);
        return 1;
    }
    printf("[can-test] ALL CHECKS PASSED\n");
    return 0;
}
#endif /* PG_LIBFUZZER */

/*
 * gw_state.c
 * ----------------------------------------------------------------------------
 * Everything the gateway shows to the outside world, all of it CLEAN data
 * or numbers (implements the gw_* functions of gw_api.h):
 *
 *   gw_stats_json()      one JSON line (docs/INTERFACES.md "stats")
 *   gw_recent_json()     last 20 clean payload snippets + last 20 AI catches
 *   gw_policy_text() / gw_set_policy_by_name()
 *   gw_clean_*()         tap: ring of the last 256 sanitized frames as pcap
 *                        records, for /dev/privgw/clean
 *   gw_mirror_tick()     Linux mirror of stats/recent/policy in --state-dir
 *
 * Locks (each held only for a copy, never while calling out):
 *   snap_lock    L4 counters + latency histograms (published every 20 ms)
 *   recent_lock  recent items and AI catches
 *   tap_lock     clean tap (+ tap_cond for readers waiting for frames)
 *   files_lock   writer file name / counters
 *   json_lock    serialises gw_stats_json (static scratch copy)
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "gw_internal.h"
#include "gw_api.h"
#include "pcap_roll.h"
#include "../../common/pg_ml.h"

typedef struct {
    double   t;
    char     proto[12];
    char     src[24], dst[24];
    uint32_t len, masks, ai;
    int      policy;                 /* pg_policy_id_t it was masked under */
    char     text[GW_RECENT_TEXT + 1];
} recent_item_t;

typedef struct {
    double   t;
    char     key[GW_AI_KEY_MAX + 1];
    uint32_t len;
    double   score;
    int      masked;
} ai_item_t;

typedef struct {
    uint32_t len;
    uint8_t  hdr[16];
    uint8_t  data[MAX_FRAME_BYTES];
} tap_entry_t;

static pthread_mutex_t snap_lock   = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t recent_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t tap_lock    = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t files_lock  = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t json_lock   = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  tap_cond;
static int             tap_cond_ready;

static recent_item_t recent[GW_RECENT_MAX];
static uint64_t      recent_total;
static ai_item_t     ai_catches[GW_RECENT_MAX];
static uint64_t      ai_total;

static tap_entry_t  *tap;
static uint64_t      tap_head;                /* frames ever pushed          */

static char          files_current[ROLL_NAME_MAX];
static uint64_t      files_written, files_bytes;

static gw_l4_stats_t json_snap;               /* under json_lock             */

/* ------------------------------------------------------------- helpers -- */
static void lock(pthread_mutex_t *mutex)
{
    int result = pthread_mutex_lock(mutex);
    if (result != 0) {
        fprintf(stderr, "[privgw] pthread_mutex_lock: %s\n", strerror(result));
    }
}

static void unlock(pthread_mutex_t *mutex)
{
    int result = pthread_mutex_unlock(mutex);
    if (result != 0) {
        fprintf(stderr, "[privgw] pthread_mutex_unlock: %s\n", strerror(result));
    }
}

/* Bounded JSON builder: never overflows, always NUL-terminated. */
typedef struct {
    char  *buf;
    size_t size, len;
} json_buf_t;

static void jb_printf(json_buf_t *jb, const char *format, ...)
{
    if (jb->size == 0 || jb->len >= jb->size - 1) {
        return;
    }
    va_list args;
    va_start(args, format);
    int written = vsnprintf(jb->buf + jb->len, jb->size - jb->len, format, args);
    va_end(args);
    if (written < 0) {
        return;
    }
    jb->len += (size_t)written;
    if (jb->len > jb->size - 1) {
        jb->len = jb->size - 1;                     /* truncated            */
    }
}

/* Quoted JSON string; control and non-ASCII bytes become \u00XX. */
static void jb_string(json_buf_t *jb, const char *text, size_t length)
{
    jb_printf(jb, "\"");
    for (size_t index = 0; index < length; index++) {
        unsigned char c = (unsigned char)text[index];
        if (c == '"' || c == '\\') {
            jb_printf(jb, "\\%c", c);
        } else if (c < 0x20 || c > 0x7E) {
            jb_printf(jb, "\\u%04x", c);
        } else {
            jb_printf(jb, "%c", c);
        }
    }
    jb_printf(jb, "\"");
}

static void jb_cstring(json_buf_t *jb, const char *text)
{
    jb_string(jb, text, strlen(text));
}

static double frame_time(uint32_t sec, uint32_t usec)
{
    return (double)sec + (double)usec / 1e6;
}

/* ---------------------------------------------------------- lifecycle -- */
int gw_state_init(void)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0 ||
        pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0 ||
        pthread_cond_init(&tap_cond, &attr) != 0) {
        fprintf(stderr, "[privgw] cannot set up the clean tap condition variable\n");
        return -1;
    }
    if (pthread_condattr_destroy(&attr) != 0) {
        fprintf(stderr, "[privgw] pthread_condattr_destroy failed\n");
    }
    tap_cond_ready = 1;
    tap_entry_t *entries = calloc(GW_TAP_FRAMES, sizeof(tap_entry_t));
    if (entries == NULL) {
        fprintf(stderr, "[privgw] out of memory: clean tap\n");
        return -1;
    }
    lock(&tap_lock);
    tap = entries;
    tap_head = 0;
    unlock(&tap_lock);
    return 0;
}

void gw_state_free(void)
{
    lock(&tap_lock);
    tap_entry_t *entries = tap;
    tap = NULL;
    unlock(&tap_lock);
    free(entries);
}

/* ------------------------------------------------- producers (threads) -- */
void gw_snap_publish(const gw_l4_stats_t *l4)
{
    lock(&snap_lock);
    g_gw.snap = *l4;
    unlock(&snap_lock);
}

void gw_files_update(const char *current, uint64_t written, uint64_t bytes)
{
    lock(&files_lock);
    snprintf(files_current, sizeof(files_current), "%s", current);
    files_written = written;
    files_bytes   = bytes;
    unlock(&files_lock);
}

static void format_endpoint(char *out, size_t size, const uint8_t ip[4], uint16_t port)
{
    snprintf(out, size, "%u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3], port);
}

void gw_recent_add(const gw_slot_t *slot, const pg_result_t *res, int policy)
{
    const frame_layers_t *layers = &slot->layers;
    if (res->proto == PG_PROTO_BINARY || res->proto == PG_PROTO_TLS ||
        layers->payload_len == 0) {
        return;                                    /* nothing readable       */
    }
    recent_item_t item;
    item.t     = frame_time(slot->ts_sec, slot->ts_usec);
    snprintf(item.proto, sizeof(item.proto), "%s", pg_app_proto_name(res->proto));
    format_endpoint(item.src, sizeof(item.src), layers->src_ip, layers->src_port);
    format_endpoint(item.dst, sizeof(item.dst), layers->dst_ip, layers->dst_port);
    item.len   = layers->payload_len;
    item.masks = res->masked_fields;
    item.ai    = res->ai_catches;
    item.policy = policy;
    uint32_t shown = layers->payload_len < GW_RECENT_TEXT ? layers->payload_len : GW_RECENT_TEXT;
    const uint8_t *payload = slot->data + layers->payload_offset;   /* masked */
    for (uint32_t index = 0; index < shown; index++) {
        uint8_t c = payload[index];
        item.text[index] = (c >= 0x20 && c <= 0x7E) ? (char)c : '.';
    }
    item.text[shown] = '\0';

    lock(&recent_lock);
    recent[recent_total % GW_RECENT_MAX] = item;
    recent_total++;
    unlock(&recent_lock);
}

/* CAN: one recent item per record that carried data, shown as
 * "ID#hex bytes |ascii|" (after masking, so it is clean). */
void gw_can_recent_add(const gw_slot_t *slot, const pg_can_result_t *res, int policy)
{
    pg_can_hdr_t hdr;
    if (pg_can_parse(slot->data, slot->caplen, &hdr) != 0 || hdr.len == 0 || hdr.err) {
        return;
    }
    recent_item_t item;
    const uint8_t *data = slot->data + PG_CAN_HDR_LEN;
    item.t = frame_time(slot->ts_sec, slot->ts_usec);
    snprintf(item.proto, sizeof(item.proto), "%s%s",
             pg_can_kind_name((pg_can_kind_t)res->kind), hdr.fd ? "/FD" : "");
    if (hdr.ext) {
        snprintf(item.src, sizeof(item.src), "0x%08X", (unsigned)hdr.id);
    } else {
        snprintf(item.src, sizeof(item.src), "0x%03X", (unsigned)hdr.id);
    }
    snprintf(item.dst, sizeof(item.dst), "%.23s", g_gw.source);
    item.len   = hdr.len;
    item.masks = res->masked_fields;
    item.ai    = 0;
    item.policy = policy;
    size_t pos = 0;
    for (uint32_t index = 0; index < hdr.len && pos + 4 < sizeof(item.text); index++) {
        pos += (size_t)snprintf(item.text + pos, sizeof(item.text) - pos, "%02X ", data[index]);
    }
    if (pos + 3 < sizeof(item.text)) {
        item.text[pos++] = '|';
        for (uint32_t index = 0; index < hdr.len && pos + 2 < sizeof(item.text); index++) {
            uint8_t c = data[index];
            item.text[pos++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '.';
        }
        item.text[pos++] = '|';
    }
    item.text[pos < sizeof(item.text) ? pos : sizeof(item.text) - 1] = '\0';

    lock(&recent_lock);
    recent[recent_total % GW_RECENT_MAX] = item;
    recent_total++;
    unlock(&recent_lock);
}

void gw_ai_add(uint32_t ts_sec, uint32_t ts_usec, const uint8_t *key,
               uint32_t key_len, uint32_t value_len, double score, int masked)
{
    ai_item_t item;
    uint32_t shown = key_len < GW_AI_KEY_MAX ? key_len : GW_AI_KEY_MAX;
    item.t = frame_time(ts_sec, ts_usec);
    if (key != NULL && shown > 0) {
        memcpy(item.key, key, shown);
    } else {
        shown = 0;
    }
    item.key[shown] = '\0';
    item.len    = value_len;
    item.score  = score;
    item.masked = masked ? 1 : 0;

    lock(&recent_lock);
    ai_catches[ai_total % GW_RECENT_MAX] = item;
    ai_total++;
    unlock(&recent_lock);
}

void gw_tap_push(const uint8_t rec_hdr[16], const uint8_t *data, uint32_t len)
{
    lock(&tap_lock);
    if (tap != NULL) {
        tap_entry_t *entry = &tap[tap_head % GW_TAP_FRAMES];
        uint32_t copy = len < MAX_FRAME_BYTES ? len : MAX_FRAME_BYTES;
        memcpy(entry->hdr, rec_hdr, 16);
        memcpy(entry->data, data, copy);
        entry->len = copy;
        tap_head++;
        if (tap_cond_ready) {
            int result = pthread_cond_broadcast(&tap_cond);
            if (result != 0) {
                fprintf(stderr, "[privgw] pthread_cond_broadcast: %s\n", strerror(result));
            }
        }
    }
    unlock(&tap_lock);
}

/* ================================================== gw_api.h: policy == */
size_t gw_policy_text(char *buf, size_t size)
{
    if (size == 0) {
        return 0;
    }
    int id = atomic_load(&g_gw.policy_id);
    int written = snprintf(buf, size, "%s\n", pg_policy_name((pg_policy_id_t)id));
    if (written < 0) {
        buf[0] = '\0';
        return 0;
    }
    return (size_t)written < size ? (size_t)written : size - 1;
}

int gw_set_policy_by_name(const char *name)
{
    pg_policy_id_t id;
    if (name == NULL || pg_policy_parse(name, &id) != 0 ||
        (int)id < 0 || id >= PG_POLICY_COUNT) {
        return -1;
    }
    int old = atomic_exchange(&g_gw.policy_id, (int)id);
    if (old != (int)id) {
        gw_policy_save();
        if (!g_gw.cfg.quiet) {
            printf("[privgw] policy %s -> %s\n", pg_policy_name((pg_policy_id_t)old),
                   pg_policy_name(id));
            fflush(stdout);
        }
    }
    return 0;
}

/* =================================================== gw_api.h: stats == */
size_t gw_stats_json(char *buf, size_t size)
{
    json_buf_t jb = { buf, size, 0 };
    if (size == 0) {
        return 0;
    }
    buf[0] = '\0';

    lock(&json_lock);
    lock(&snap_lock);
    json_snap = g_gw.snap;
    unlock(&snap_lock);
    char current[ROLL_NAME_MAX];
    uint64_t written, bytes;
    lock(&files_lock);
    memcpy(current, files_current, sizeof(current));
    written = files_written;
    bytes   = files_bytes;
    unlock(&files_lock);

    const pg_counts_t *counts = &json_snap.counts;
    uint64_t masked_total = 0;
    for (int type = 0; type < PG_MASK_COUNT; type++) {
        masked_total += counts->masked[type];
    }
    uint64_t now_ns = pg_now_ns();
    uint64_t in_ring = atomic_load(&g_gw.stage[GW_ST_CAP].done) -
                       atomic_load(&g_gw.stage[GW_ST_WR].done);

    jb_printf(&jb, "{\"t\":%lld,\"uptime_s\":%llu,\"pid\":%d,\"mode\":",
              (long long)time(NULL),
              (unsigned long long)((now_ns - g_gw.start_ns) / 1000000000ull),
              (int)getpid());
    jb_cstring(&jb, g_gw.mode != NULL ? g_gw.mode : "");
    jb_printf(&jb, ",\"iface\":");
    jb_cstring(&jb, g_gw.source);
    jb_printf(&jb, ",\"link\":\"%s\"", gw_is_can() ? "can" : "ethernet");
    if (gw_is_can()) {
        const pg_can_counts_t *can = &json_snap.can;
        jb_printf(&jb, ",\"can\":{\"frames\":%llu,\"ids_seen\":%llu,\"ext\":%llu,\"fd\":%llu,"
                  "\"rtr\":%llu,\"isotp_msgs\":%llu,\"isotp_errors\":%llu,\"j1939_tp\":%llu,"
                  "\"masked_bytes\":%llu,\"unknown_wiped\":%llu,\"malformed\":%llu,"
                  "\"error_frames\":%llu,\"kinds\":{\"raw\":%llu,\"isotp\":%llu,\"j1939\":%llu},"
                  "\"listen_only\":%d}",
                  (unsigned long long)can->frames, (unsigned long long)can->ids_seen,
                  (unsigned long long)can->ext_ids, (unsigned long long)can->fd_frames,
                  (unsigned long long)can->rtr_frames, (unsigned long long)can->isotp_msgs,
                  (unsigned long long)can->isotp_errors, (unsigned long long)can->j1939_tp_msgs,
                  (unsigned long long)can->masked_bytes, (unsigned long long)can->unknown_wiped,
                  (unsigned long long)(can->malformed + atomic_load(&g_gw.rejects_l2)),
                  (unsigned long long)can->by_kind[PG_CAN_KIND_ERROR],
                  (unsigned long long)can->by_kind[PG_CAN_KIND_RAW],
                  (unsigned long long)can->by_kind[PG_CAN_KIND_ISOTP],
                  (unsigned long long)can->by_kind[PG_CAN_KIND_J1939],
                  g_gw.cfg.can_spec != NULL ? g_gw.cfg.can_opts.listen_only : -1);
    }
    jb_printf(&jb, ",\"pkts\":%llu,\"bytes\":%llu,\"drops_bpf\":%llu,\"drops_ring\":%llu,"
              "\"ignored\":%llu,",
              (unsigned long long)atomic_load(&g_gw.pkts),
              (unsigned long long)atomic_load(&g_gw.bytes),
              (unsigned long long)atomic_load(&g_gw.drops_kernel),
              (unsigned long long)atomic_load(&g_gw.drops_ring),
              (unsigned long long)atomic_load(&g_gw.ignored));
    jb_printf(&jb, "\"rejects\":{\"l2\":%llu,\"l3\":%llu,\"l4\":%llu,\"decode\":%llu,\"trunc\":%llu},",
              (unsigned long long)atomic_load(&g_gw.rejects_l2),
              (unsigned long long)atomic_load(&g_gw.rejects_l3),
              (unsigned long long)json_snap.rejects_l4,
              (unsigned long long)(counts->decode_errors + json_snap.decode_extra),
              (unsigned long long)json_snap.rejects_trunc);
    jb_printf(&jb, "\"masked\":{");
    for (int type = 0; type < PG_MASK_COUNT; type++) {
        jb_printf(&jb, "%s", type ? "," : "");
        jb_cstring(&jb, pg_mask_name((pg_mask_type_t)type));
        jb_printf(&jb, ":%llu", (unsigned long long)counts->masked[type]);
    }
    jb_printf(&jb, "},\"masked_total\":%llu,\"ai_flagged\":%llu,\"ml_scored\":%llu,"
              "\"wiped\":%llu,\"tls_dropped\":%llu,",
              (unsigned long long)masked_total,
              (unsigned long long)counts->ai_flagged,
              (unsigned long long)counts->ml_scored,
              (unsigned long long)atomic_load(&g_gw.wiped),
              (unsigned long long)counts->tls_dropped);
    const pg_lat_hist_t *lat = &json_snap.lat, *ml = &json_snap.ml;
    jb_printf(&jb, "\"lat_us\":{\"p50\":%.3f,\"p99\":%.3f,\"max\":%.3f,\"n\":%llu},",
              (double)pg_lat_percentile(lat, 50.0) / 1000.0,
              (double)pg_lat_percentile(lat, 99.0) / 1000.0,
              (double)lat->max_ns / 1000.0, (unsigned long long)lat->count);
    jb_printf(&jb, "\"ml_ns\":{\"p50\":%llu,\"p99\":%llu,\"max\":%llu,\"n\":%llu},",
              (unsigned long long)pg_lat_percentile(ml, 50.0),
              (unsigned long long)pg_lat_percentile(ml, 99.0),
              (unsigned long long)ml->max_ns, (unsigned long long)ml->count);
    jb_printf(&jb, "\"files\":{\"written\":%llu,\"bytes\":%llu,\"current\":",
              (unsigned long long)written, (unsigned long long)bytes);
    jb_cstring(&jb, current);
    jb_printf(&jb, "},\"restarts\":%u,\"policy\":", (unsigned)pg_hb_restart_count());
    jb_cstring(&jb, pg_policy_name((pg_policy_id_t)atomic_load(&g_gw.policy_id)));
    jb_printf(&jb, ",\"model\":");
    jb_cstring(&jb, pg_ml_model_name());
    jb_printf(&jb, ",\"frames_out\":%llu,\"write_errors\":%llu,\"ring\":%u,\"ring_used\":%llu}\n",
              (unsigned long long)atomic_load(&g_gw.frames_written),
              (unsigned long long)atomic_load(&g_gw.write_errors),
              (unsigned)(g_gw.ring_mask + 1u), (unsigned long long)in_ring);
    unlock(&json_lock);
    return jb.len;
}

/* ================================================== gw_api.h: recent == */
size_t gw_recent_json(char *buf, size_t size)
{
    json_buf_t jb = { buf, size, 0 };
    if (size == 0) {
        return 0;
    }
    buf[0] = '\0';
    lock(&recent_lock);
    jb_printf(&jb, "{\"items\":[");
    uint64_t first = recent_total > GW_RECENT_MAX ? recent_total - GW_RECENT_MAX : 0;
    for (uint64_t index = first; index < recent_total; index++) {
        const recent_item_t *item = &recent[index % GW_RECENT_MAX];
        jb_printf(&jb, "%s{\"t\":%.3f,\"proto\":", index == first ? "" : ",", item->t);
        jb_cstring(&jb, item->proto);
        jb_printf(&jb, ",\"src\":\"%s\",\"dst\":\"%s\",\"len\":%u,\"masks\":%u,\"ai\":%u,\"policy\":",
                  item->src, item->dst, item->len, item->masks, item->ai);
        jb_cstring(&jb, pg_policy_name((pg_policy_id_t)item->policy));
        jb_printf(&jb, ",\"text\":");
        jb_cstring(&jb, item->text);
        jb_printf(&jb, "}");
    }
    jb_printf(&jb, "],\"ai_catches\":[");
    first = ai_total > GW_RECENT_MAX ? ai_total - GW_RECENT_MAX : 0;
    for (uint64_t index = first; index < ai_total; index++) {
        const ai_item_t *item = &ai_catches[index % GW_RECENT_MAX];
        jb_printf(&jb, "%s{\"t\":%.3f,\"key\":", index == first ? "" : ",", item->t);
        jb_cstring(&jb, item->key);
        jb_printf(&jb, ",\"len\":%u,\"score\":%.3f,\"masked\":%d}",
                  item->len, item->score, item->masked);
    }
    jb_printf(&jb, "]}\n");
    unlock(&recent_lock);
    return jb.len;
}

/* ============================================ gw_api.h: clean stream == */
size_t gw_clean_pcap_header(uint8_t *buf, size_t size)
{
    if (size < 24) {
        return 0;
    }
    roll_global_header(buf);
    return 24;
}

uint64_t gw_clean_begin(void)
{
    lock(&tap_lock);
    uint64_t oldest = tap_head > GW_TAP_FRAMES ? tap_head - GW_TAP_FRAMES : 0;
    unlock(&tap_lock);
    return oldest;
}

size_t gw_clean_read(uint64_t *cursor, uint8_t *buf, size_t size)
{
    size_t copied = 0;
    lock(&tap_lock);
    if (tap != NULL) {
        uint64_t oldest = tap_head > GW_TAP_FRAMES ? tap_head - GW_TAP_FRAMES : 0;
        if (*cursor < oldest) {
            *cursor = oldest;                      /* reader fell behind     */
        }
        while (*cursor < tap_head) {
            const tap_entry_t *entry = &tap[*cursor % GW_TAP_FRAMES];
            size_t need = 16u + entry->len;
            if (copied + need > size) {
                break;                             /* never split a record   */
            }
            memcpy(buf + copied, entry->hdr, 16);
            memcpy(buf + copied + 16, entry->data, entry->len);
            copied += need;
            (*cursor)++;
        }
    }
    unlock(&tap_lock);
    return copied;
}

int gw_clean_wait(uint64_t cursor, int timeout_ms)
{
    struct timespec until;
    if (clock_gettime(CLOCK_MONOTONIC, &until) != 0) {
        return 0;
    }
    if (timeout_ms < 0) {
        timeout_ms = 0;
    }
    until.tv_sec  += timeout_ms / 1000;
    until.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec++;
        until.tv_nsec -= 1000000000L;
    }
    lock(&tap_lock);
    while (tap_head <= cursor && tap_cond_ready) {
        int result = pthread_cond_timedwait(&tap_cond, &tap_lock, &until);
        if (result == ETIMEDOUT) {
            break;
        }
        if (result != 0) {
            fprintf(stderr, "[privgw] pthread_cond_timedwait: %s\n", strerror(result));
            break;
        }
    }
    int ready = tap_head > cursor;
    unlock(&tap_lock);
    return ready;
}

/* ===================================================== Linux mirror == */
static char mirror_buf[65536];               /* main thread only           */
static char mirror_policy[32];               /* what we last wrote         */

/* Write text to dir/name atomically (temp file + rename). */
static int write_atomic(const char *dir, const char *name, const char *text, size_t length)
{
    char path[1024], temp[1024];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path) ||
        snprintf(temp, sizeof(temp), "%s/.%s.tmp", dir, name) >= (int)sizeof(temp)) {
        return -1;
    }
    int fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = write(fd, text + offset, length - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            close(fd);
            unlink(temp);
            return -1;
        }
        offset += (size_t)written;
    }
    if (close(fd) != 0 || rename(temp, path) != 0) {
        unlink(temp);
        return -1;
    }
    return 0;
}

/* ========================================= policy across restarts == */
static pthread_mutex_t policy_save_lock = PTHREAD_MUTEX_INITIALIZER;
static int policy_save_warned;

void gw_policy_save(void)
{
    const char *dir = g_gw.cfg.out_dir;
    if (dir == NULL) {
        return;
    }
    pthread_mutex_lock(&policy_save_lock);       /* resmgr + main may race   */
    char text[32];
    int length = snprintf(text, sizeof(text), "%s\n",
                          pg_policy_name((pg_policy_id_t)atomic_load(&g_gw.policy_id)));
    if (length > 0 && write_atomic(dir, GW_POLICY_SAVE_FILE, text, (size_t)length) != 0 &&
        !policy_save_warned) {
        policy_save_warned = 1;
        fprintf(stderr, "[privgw] warning: cannot save the policy to %s/%s (%s); "
                "a restart would fall back to --policy\n", dir, GW_POLICY_SAVE_FILE,
                strerror(errno));
    }
    pthread_mutex_unlock(&policy_save_lock);
}

int gw_policy_restore(void)
{
    uint32_t restarts = pg_hb_restart_count();
    if (restarts == 0 || g_gw.cfg.out_dir == NULL) {
        return 0;                                /* fresh start: --policy    */
    }
    char path[1024], text[32];
    if (snprintf(path, sizeof(path), "%s/%s", g_gw.cfg.out_dir, GW_POLICY_SAVE_FILE) >=
        (int)sizeof(path)) {
        return 0;
    }
#ifdef O_NOFOLLOW
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
#else
    int fd = open(path, O_RDONLY | O_CLOEXEC);
#endif
    if (fd < 0) {
        return 0;
    }
    /* Only a file this gateway could have written: a regular file of our
     * own user that nobody else may write. Otherwise anyone with write access
     * to out_dir could plant "lenient" and weaken the policy at the next
     * restart. */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        close(fd);
        fprintf(stderr, "[privgw] restart %u: ignored %s (not a private file of this user)\n",
                (unsigned)restarts, path);
        return 0;
    }
    ssize_t got = read(fd, text, sizeof(text) - 1);
    close(fd);
    if (got <= 0) {
        return 0;
    }
    text[got] = '\0';
    text[strcspn(text, " \t\r\n")] = '\0';
    pg_policy_id_t id;
    if (pg_policy_parse(text, &id) != 0) {
        fprintf(stderr, "[privgw] restart %u: ignored unknown saved policy '%s' in %s\n",
                (unsigned)restarts, text, path);
        return 0;
    }
    int old = atomic_exchange(&g_gw.policy_id, (int)id);
    /* always printed (also with -q): the operator must see why the policy
     * differs from the command line */
    fprintf(stderr, "[privgw] restart %u: restored policy %s from %s (command line: %s)\n",
            (unsigned)restarts, pg_policy_name(id), path, pg_policy_name((pg_policy_id_t)old));
    return 1;
}

/* Read dir/policy, trimmed. Returns 0 or -1 if missing. */
static int read_policy_file(const char *dir, char *out, size_t size)
{
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/policy", dir) >= (int)sizeof(path)) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ssize_t got = read(fd, out, size - 1);
    if (close(fd) != 0 || got < 0) {
        return -1;
    }
    out[got] = '\0';
    char *start = out;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    size_t length = strlen(start);
    while (length > 0 && (start[length - 1] == ' ' || start[length - 1] == '\t' ||
                          start[length - 1] == '\r' || start[length - 1] == '\n')) {
        length--;
    }
    memmove(out, start, length);
    out[length] = '\0';
    return 0;
}

void gw_mirror_tick(const char *dir)
{
    static int dir_ready, warned;
    if (!dir_ready) {
        if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
            if (!warned) {
                fprintf(stderr, "[privgw] state dir '%s': %s (mirror disabled)\n",
                        dir, strerror(errno));
                warned = 1;
            }
            return;
        }
        dir_ready = 1;
    }

    /* 1. someone else changed the policy file? (only if it differs from
     *    what we wrote last time) */
    char content[64];
    int have_file = read_policy_file(dir, content, sizeof(content)) == 0;
    if (have_file && mirror_policy[0] != '\0' && strcmp(content, mirror_policy) != 0) {
        if (gw_set_policy_by_name(content) != 0) {
            fprintf(stderr, "[privgw] ignored unknown policy '%s' in %s/policy\n",
                    content, dir);
        }
    }

    /* 2. stats and recent */
    size_t length = gw_stats_json(mirror_buf, sizeof(mirror_buf));
    int failed = write_atomic(dir, "stats", mirror_buf, length) != 0;
    length = gw_recent_json(mirror_buf, sizeof(mirror_buf));
    failed |= write_atomic(dir, "recent", mirror_buf, length) != 0;

    /* 3. policy: only rewritten when it changed (or the file is wrong) */
    const char *current = pg_policy_name((pg_policy_id_t)atomic_load(&g_gw.policy_id));
    if (!have_file || strcmp(content, current) != 0 || strcmp(mirror_policy, current) != 0) {
        char text[40];
        int written = snprintf(text, sizeof(text), "%s\n", current);
        if (written > 0 && write_atomic(dir, "policy", text, (size_t)written) == 0) {
            snprintf(mirror_policy, sizeof(mirror_policy), "%s", current);
        } else {
            failed = 1;
        }
    }
    if (failed && !warned) {
        fprintf(stderr, "[privgw] warning: cannot write state files in '%s': %s\n",
                dir, strerror(errno));
        warned = 1;
    }
}

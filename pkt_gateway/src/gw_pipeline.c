/*
 * gw_pipeline.c
 * ----------------------------------------------------------------------------
 * The streaming core of privgw (FR-3, FR-4, FR-16): a fixed ring of N slots
 * allocated once, and 5 persistent threads that each own one step.
 *
 *   capture -> L2 Ethernet -> L3 IPv4 -> L4 TCP/UDP + rules + ML -> writer
 *
 * Ring indices are 64-bit counters that only grow. Stage k may work on frame
 * i once stage k-1 has published done > i; the capture thread may reuse a
 * slot once the writer's done has passed it (done - writer.done < N).
 * Publishing is an atomic release store, so a stage sees the slot contents
 * of the previous stage (acquire load). A stage with nothing to do sleeps
 * on its own condition variable for at most 100 ms, then bumps its `alive`
 * counter: the main loop stops the supervisor heartbeat only when a stage
 * has not moved for GW_STALL_MS, i.e. it is really stuck.
 *
 * Fail closed (headers kept by default so Wireshark can decode the file):
 *   L2 fails (not IPv4, too short) -> wipe everything after the 14-byte
 *                                     Ethernet header (all of it if < 14)
 *   L3 fails                       -> wipe from the IP header on
 *   L4 fails (ICMP, bad header)    -> wipe after the IP header
 *   truncated (caplen < wire len)  -> wipe the payload       (rejects.trunc)
 *   pg_sanitize() says wipe        -> wipe the payload       (rejects.decode)
 *   bytes after the IP packet (Ethernet padding / trailer) are always zeroed
 * --zero-headers additionally zeroes L2-L4 headers (rejected frames: all).
 * The writer zeroes the whole slot after writing it, before freeing it.
 *
 * CAN link (g_gw.linktype 227, LINKTYPE_CAN_SOCKETCAN records):
 *   L2 validates the 8-byte CAN header (pg_can_parse); a bad record keeps
 *      the header and loses its data (all of it if < 8 bytes)
 *   L3 has nothing to do (no IP)
 *   L4 runs pg_can_sanitize(): ISO-TP / UDS / OBD-II VIN, J1939, per-id
 *      rules, strict allow-list. Truncated records lose their data.
 *   The ISO-TP and J1939 state lives in the L4 thread, which sees the
 *   frames in capture order, so multi-frame messages are masked as they
 *   stream through and nothing is patched after it was written.
 * ----------------------------------------------------------------------------
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE                 /* pthread_setname_np */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include "gw_internal.h"
#include "pcap_roll.h"

gw_t g_gw;

static const char *const stage_names[GW_STAGES] =
    { "pg-capture", "pg-l2", "pg-l3", "pg-l4", "pg-writer" };

static uint8_t          *drop_scratch;      /* live frames dropped (ring full) */
static pg_flow_table_t  *flow_table;
static gw_l4_stats_t     l4_local;          /* L4 thread only                  */
static uint64_t          l4_last_publish;
static int               l4_dirty;
static const gw_slot_t  *l4_current;        /* frame being sanitized (AI cb)   */
static pcap_roll_t       roller;            /* writer thread only              */
static int               rt_refused;        /* real-time scheduling refused    */

/* ------------------------------------------------------------- helpers -- */
uint64_t gw_now_wall_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * 1000000000ull + (uint64_t)now.tv_nsec;
}

/* --can-rules FILE: replace the built-in bench rules (pg_can_rules_parse).
 * Returns 0 or -1 (message printed). */
static int gw_load_can_rules(const char *path)
{
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "[privgw] cannot open --can-rules '%s': %s\n", path, strerror(errno));
        return -1;
    }
    static char text[16384];
    size_t got = fread(text, 1, sizeof(text) - 1, file);
    int too_big = !feof(file);
    if (fclose(file) != 0) {
        fprintf(stderr, "[privgw] fclose '%s': %s\n", path, strerror(errno));
    }
    if (too_big) {
        fprintf(stderr, "[privgw] --can-rules '%s' is larger than %zu bytes\n",
                path, sizeof(text) - 1);
        return -1;
    }
    text[got] = '\0';
    pg_can_rules_clear(g_gw.can_state);
    int added = pg_can_rules_parse(g_gw.can_state, text);
    if (added < 0) {
        fprintf(stderr, "[privgw] --can-rules '%s': line %d is not "
                "\"<id> [ext|std] safe|gps_e7|wipe|id|token [start [len]]\"\n",
                path, -added);
        return -1;
    }
    if (!g_gw.cfg.quiet) {
        printf("[privgw] %d CAN rule(s) from %s\n", added, path);
    }
    return 0;
}

static void check_pthread(int result, const char *what)
{
    if (result != 0) {
        fprintf(stderr, "[privgw] %s: %s\n", what, strerror(result));
    }
}

/* Wake the stage whose input just grew. */
static void stage_signal(gw_stage_t *stage)
{
    check_pthread(pthread_mutex_lock(&stage->lock), "pthread_mutex_lock");
    check_pthread(pthread_cond_signal(&stage->cond), "pthread_cond_signal");
    check_pthread(pthread_mutex_unlock(&stage->lock), "pthread_mutex_unlock");
}

/* Stage k finished frames up to done: publish, then wake the next stage
 * (the writer's "next" is the capture thread, waiting for free slots). */
static void stage_publish(int k, uint64_t done)
{
    atomic_store_explicit(&g_gw.stage[k].done, done, memory_order_release);
    stage_signal(&g_gw.stage[(k + 1) % GW_STAGES]);
}

static void stage_exit(int k)
{
    atomic_store_explicit(&g_gw.stage[k].exited, 1, memory_order_release);
    stage_signal(&g_gw.stage[(k + 1) % GW_STAGES]);
}

static void bump_alive(int k)
{
    atomic_fetch_add_explicit(&g_gw.stage[k].alive, 1, memory_order_relaxed);
}

/* 1 if the input of stage k (k >= 1) has a frame beyond next, or ended. */
static int input_ready(int k, uint64_t next)
{
    const gw_stage_t *prev = &g_gw.stage[k - 1];
    return atomic_load_explicit(&prev->done, memory_order_acquire) > next ||
           atomic_load_explicit(&prev->exited, memory_order_acquire);
}

static int capture_may_go(uint64_t produced)
{
    uint64_t freed = atomic_load_explicit(&g_gw.stage[GW_ST_WR].done, memory_order_acquire);
    return produced - freed < (uint64_t)g_gw.ring_mask + 1u ||
           atomic_load_explicit(&g_gw.stop_capture, memory_order_relaxed);
}

/* Sleep on stage k's condition variable for at most GW_WAIT_MS unless the
 * condition already holds (re-checked under the lock: no lost wake-ups). */
static void stage_sleep(int k, uint64_t next)
{
    gw_stage_t *stage = &g_gw.stage[k];
    struct timespec until;
    if (clock_gettime(CLOCK_MONOTONIC, &until) != 0) {
        fprintf(stderr, "[privgw] clock_gettime: %s\n", strerror(errno));
        return;
    }
    until.tv_nsec += GW_WAIT_MS * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec++;
        until.tv_nsec -= 1000000000L;
    }
    check_pthread(pthread_mutex_lock(&stage->lock), "pthread_mutex_lock");
    int ready = (k == GW_ST_CAP) ? capture_may_go(next) : input_ready(k, next);
    if (!ready) {
        int result = pthread_cond_timedwait(&stage->cond, &stage->lock, &until);
        if (result != 0 && result != ETIMEDOUT) {
            fprintf(stderr, "[privgw] pthread_cond_timedwait: %s\n", strerror(result));
        }
    }
    check_pthread(pthread_mutex_unlock(&stage->lock), "pthread_mutex_unlock");
}

/* Wait until stage k (>= 1) has input beyond next. Returns 1 and the
 * available count, or 0 when the previous stage has exited and everything
 * is consumed. idle() (may be NULL) runs before each sleep. */
static int wait_for_input(int k, uint64_t next, uint64_t *available, void (*idle)(void))
{
    const gw_stage_t *prev = &g_gw.stage[k - 1];
    for (;;) {
        bump_alive(k);
        int ended = atomic_load_explicit(&prev->exited, memory_order_acquire);
        uint64_t done = atomic_load_explicit(&prev->done, memory_order_acquire);
        if (done > next) {
            *available = done;
            return 1;
        }
        if (ended) {
            return 0;
        }
        if (idle != NULL) {
            idle();
        }
        stage_sleep(k, next);
    }
}

/* Fail closed: zero frame bytes from `from` to the end of the capture
 * (with --zero-headers: the whole frame). Counts the frame as wiped. */
static void wipe_from(gw_slot_t *slot, uint32_t from)
{
    if (g_gw.cfg.zero_headers || from > slot->caplen) {
        from = g_gw.cfg.zero_headers ? 0 : slot->caplen;
    }
    if (from < slot->caplen) {
        memset(slot->data + from, 0, slot->caplen - from);
    }
    atomic_fetch_add_explicit(&g_gw.wiped, 1, memory_order_relaxed);
}

/* RFC 1071 sum of 16-bit big-endian words (odd byte padded), unfolded. */
static uint64_t ones_sum(const uint8_t *data, uint32_t length, uint64_t sum)
{
    uint32_t index = 0;
    for (; index + 1 < length; index += 2) {
        sum += (uint32_t)((data[index] << 8) | data[index + 1]);
    }
    if (length & 1u) {
        sum += (uint32_t)data[length - 1] << 8;
    }
    return sum;
}

static uint16_t fold_sum(uint64_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)sum;
}

/* Recompute the TCP or UDP checksum of a frame whose whole IP packet is in
 * the capture. A UDP checksum of 0 (disabled) stays 0. */
static void recompute_l4_checksum(uint8_t *frame, const frame_layers_t *layers)
{
    uint32_t l4_offset = ETH_HEADER_LEN + layers->ip_header_len;
    uint8_t *l4 = frame + l4_offset;
    uint32_t l4_len, field;

    if (layers->ip_protocol == IP_PROTO_TCP) {
        l4_len = (uint32_t)layers->ip_total_len - layers->ip_header_len;
        field  = 16;
    } else {
        if (l4[6] == 0 && l4[7] == 0) {
            return;                               /* checksum not used      */
        }
        l4_len = layers->udp_length;
        field  = 6;
    }
    l4[field] = 0;
    l4[field + 1] = 0;
    uint64_t sum = ones_sum(layers->src_ip, 4, 0);
    sum = ones_sum(layers->dst_ip, 4, sum);
    sum += layers->ip_protocol;
    sum += l4_len;
    sum = ones_sum(l4, l4_len, sum);
    uint16_t checksum = (uint16_t)~fold_sum(sum);
    if (checksum == 0 && layers->ip_protocol == IP_PROTO_UDP) {
        checksum = 0xFFFFu;
    }
    l4[field]     = (uint8_t)(checksum >> 8);
    l4[field + 1] = (uint8_t)(checksum & 0xFFu);
}

/* ----------------------------------------------------- thread creation -- */
int gw_thread_create(pthread_t *thread, int prio, void *(*fn)(void *),
                     void *arg, const char *name)
{
    int result;
    if (!rt_refused) {
        pthread_attr_t attr;
        struct sched_param param;
        memset(&param, 0, sizeof(param));
        param.sched_priority = prio;
        result = pthread_attr_init(&attr);
        if (result == 0) {
            if ((result = pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED)) == 0 &&
                (result = pthread_attr_setschedpolicy(&attr, SCHED_RR)) == 0 &&
                (result = pthread_attr_setschedparam(&attr, &param)) == 0) {
                result = pthread_create(thread, &attr, fn, arg);
            }
            check_pthread(pthread_attr_destroy(&attr), "pthread_attr_destroy");
        }
        if (result == 0) {
            goto created;
        }
        if (result != EPERM && result != EINVAL && result != ENOTSUP) {
            return result;
        }
        fprintf(stderr, "[privgw] warning: real-time priority %d refused (%s); "
                "continuing with normal scheduling (run as root for SCHED_RR)\n",
                prio, strerror(result));
        rt_refused = 1;
    }
    result = pthread_create(thread, NULL, fn, arg);
    if (result != 0) {
        return result;
    }
created:
#if defined(__linux__) || defined(__QNX__)
    if (pthread_setname_np(*thread, name) != 0) {
        /* thread names are only a debugging aid (pidin / top -H) */
    }
#else
    (void)name;
#endif
    return 0;
}

void gw_set_self_priority(int prio)
{
    if (rt_refused) {
        return;
    }
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = prio;
    int result = pthread_setschedparam(pthread_self(), SCHED_RR, &param);
    if (result != 0) {
        fprintf(stderr, "[privgw] warning: real-time priority %d refused (%s); "
                "continuing with normal scheduling (run as root for SCHED_RR)\n",
                prio, strerror(result));
        rt_refused = 1;
    }
}

/* ===================================================== CAPTURE THREAD == */
static void *capture_thread(void *argument)
{
    (void)argument;
    capture_t *cap = &g_gw.cap;
    int lossless = cap->lossless && !g_gw.cfg.replay_lossy;
    uint64_t produced = 0, last_poll = 0;

    while (!atomic_load_explicit(&g_gw.stop_capture, memory_order_relaxed)) {
        bump_alive(GW_ST_CAP);
        uint64_t now = pg_now_ns();
        if (now - last_poll >= 250000000ull) {
            last_poll = now;
            atomic_store_explicit(&g_gw.drops_kernel, cap->kernel_drops(cap),
                                  memory_order_relaxed);
        }
        uint64_t freed = atomic_load_explicit(&g_gw.stage[GW_ST_WR].done,
                                              memory_order_acquire);
        int has_space = produced - freed < (uint64_t)g_gw.ring_mask + 1u;
        if (!has_space && lossless) {
            stage_sleep(GW_ST_CAP, produced);       /* replay: wait, no loss */
            continue;
        }
        gw_slot_t *slot = &g_gw.ring[produced & g_gw.ring_mask];
        uint8_t *buffer = has_space ? slot->data : drop_scratch;
        cap_frame_t frame;
        int result = cap->next(cap, buffer, MAX_FRAME_BYTES, &frame);
        if (result == CAP_TIMEOUT) {
            continue;
        }
        if (result == CAP_EOF) {
            break;
        }
        if (result == CAP_ERROR) {
            atomic_store(&g_gw.capture_error, 1);
            break;
        }
        if (!has_space) {                           /* live: ring full       */
            memset(drop_scratch, 0, frame.caplen);
            atomic_fetch_add_explicit(&g_gw.drops_ring, 1, memory_order_relaxed);
            continue;
        }
        slot->seq      = produced;
        slot->caplen   = frame.caplen;
        slot->wirelen  = frame.wirelen;
        slot->ts_sec   = frame.ts_sec;
        slot->ts_usec  = frame.ts_usec;
        slot->verdict  = GW_V_OK;
        slot->status   = FRAME_OK;
        slot->t_enq_ns = pg_now_ns();
        atomic_fetch_add_explicit(&g_gw.pkts, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_gw.bytes, frame.wirelen, memory_order_relaxed);
        produced++;
        stage_publish(GW_ST_CAP, produced);
    }
    atomic_store_explicit(&g_gw.drops_kernel, cap->kernel_drops(cap), memory_order_relaxed);
    stage_exit(GW_ST_CAP);
    return NULL;
}

/* ========================================================== L2 THREAD == */
static void *layer2_thread(void *argument)
{
    (void)argument;
    uint64_t next = 0, available;
    while (wait_for_input(GW_ST_L2, next, &available, NULL)) {
        for (; next < available; next++) {
            gw_slot_t *slot = &g_gw.ring[next & g_gw.ring_mask];
            if (gw_is_can()) {
                pg_can_hdr_t hdr;
                if (pg_can_parse(slot->data, slot->caplen, &hdr) != 0) {
                    slot->verdict = GW_V_L2;
                    slot->status  = (uint8_t)FRAME_ERR_TOO_SHORT;
                    atomic_fetch_add_explicit(&g_gw.rejects_l2, 1, memory_order_relaxed);
                    wipe_from(slot, slot->caplen < PG_CAN_HDR_LEN ? 0 : PG_CAN_HDR_LEN);
                }
                stage_publish(GW_ST_L2, next + 1);
                bump_alive(GW_ST_L2);
                continue;
            }
            frame_status_t status = layer2_parse(slot->data, slot->caplen, &slot->layers);
            if (status != FRAME_OK) {
                slot->verdict = GW_V_L2;
                slot->status  = (uint8_t)status;
                atomic_fetch_add_explicit(&g_gw.rejects_l2, 1, memory_order_relaxed);
                wipe_from(slot, slot->caplen < ETH_HEADER_LEN ? 0 : ETH_HEADER_LEN);
            }
            stage_publish(GW_ST_L2, next + 1);
            bump_alive(GW_ST_L2);
        }
    }
    stage_exit(GW_ST_L2);
    return NULL;
}

/* ========================================================== L3 THREAD == */
static void *layer3_thread(void *argument)
{
    (void)argument;
    uint64_t next = 0, available;
    while (wait_for_input(GW_ST_L3, next, &available, NULL)) {
        for (; next < available; next++) {
            gw_slot_t *slot = &g_gw.ring[next & g_gw.ring_mask];
            if (slot->verdict == GW_V_OK && !gw_is_can()) {
                frame_status_t status = layer3_parse(slot->data, slot->caplen,
                                                     slot->wirelen, &slot->layers);
                if (status != FRAME_OK) {
                    slot->verdict = GW_V_L3;
                    slot->status  = (uint8_t)status;
                    atomic_fetch_add_explicit(&g_gw.rejects_l3, 1, memory_order_relaxed);
                    wipe_from(slot, ETH_HEADER_LEN);
                }
            }
            stage_publish(GW_ST_L3, next + 1);
            bump_alive(GW_ST_L3);
        }
    }
    stage_exit(GW_ST_L3);
    return NULL;
}

/* ========================================================== L4 THREAD == */
static void l4_publish(void)
{
    if (!l4_dirty) {
        return;
    }
    gw_snap_publish(&l4_local);
    l4_dirty = 0;
    l4_last_publish = pg_now_ns();
}

/* AI-catch callback from pg_sanitize(): never receives the value. */
static void l4_on_ai(void *user, const uint8_t *key, uint32_t key_len,
                     uint32_t value_len, double score, int masked)
{
    (void)user;
    if (l4_current != NULL) {
        gw_ai_add(l4_current->ts_sec, l4_current->ts_usec, key, key_len,
                  value_len, score, masked);
    }
}

/* SIGUSR1 test hook: behave like a hung stage for 3 s (no alive bumps),
 * so the supervisor's hang detection can be demonstrated. */
static void l4_test_stall(void)
{
    if (!atomic_exchange(&g_gw.stall_l4, 0)) {
        return;
    }
    fprintf(stderr, "[privgw] TEST: L4 thread stalls for 3 s (SIGUSR1)\n");
    struct timespec pause = { 3, 0 };
    while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {
    }
}

/* CAN record that passed L2: the CAN sanitizer (pg_can.c). */
static void l4_process_can(gw_slot_t *slot)
{
    if (slot->caplen < slot->wirelen) {
        l4_local.rejects_trunc++;                   /* cannot see it all    */
        wipe_from(slot, PG_CAN_HDR_LEN);
        return;
    }
    int policy = atomic_load_explicit(&g_gw.policy_id, memory_order_relaxed);
    if (policy < 0 || policy >= PG_POLICY_COUNT) {
        policy = PG_POLICY_STANDARD;
    }
    uint64_t ts_ns = (uint64_t)slot->ts_sec * 1000000000ull + (uint64_t)slot->ts_usec * 1000ull;
    pg_can_result_t result = pg_can_sanitize(g_gw.can_state, &g_gw.policies[policy],
                                             &l4_local.counts, &l4_local.can,
                                             slot->data, slot->caplen, ts_ns);
    if (result.wiped) {
        atomic_fetch_add_explicit(&g_gw.wiped, 1, memory_order_relaxed);
    }
    gw_can_recent_add(slot, &result, policy);
}

/* Layer 4 + rules + ML for one frame that passed L2 and L3. */
static void l4_process(gw_slot_t *slot, pg_rules_ctx_t *ctx)
{
    if (gw_is_can()) {
        l4_process_can(slot);
        return;
    }
    frame_layers_t *layers = &slot->layers;
    frame_status_t status = layer4_parse(slot->data, slot->caplen, layers);
    if (status != FRAME_OK) {
        slot->verdict = GW_V_L4;
        slot->status  = (uint8_t)status;
        l4_local.rejects_l4++;
        wipe_from(slot, ETH_HEADER_LEN + layers->ip_header_len);
        return;
    }
    /* --ignore-ports: the gateway's own management traffic (SSH, dashboard).
     * Not stored and not tapped: storing it recorded the dashboard's own
     * responses (75% of a demo file), and `ssh ... cat /dev/privgw/clean`
     * fed the clean stream back into the capture (8 MB/s loop until the
     * writer stalled). Wiped like any other frame. */
    if (g_gw.cfg.ignore_count > 0 &&
        (layers->ip_protocol == 6 || layers->ip_protocol == 17)) {
        for (int index = 0; index < g_gw.cfg.ignore_count; index++) {
            uint16_t port = g_gw.cfg.ignore_ports[index];
            if (layers->src_port == port || layers->dst_port == port) {
                slot->verdict = GW_V_IGNORED;
                memset(slot->data, 0, slot->caplen);
                atomic_fetch_add_explicit(&g_gw.ignored, 1, memory_order_relaxed);
                return;
            }
        }
    }
    uint8_t *payload = slot->data + layers->payload_offset;
    uint32_t length  = layers->payload_len;
    uint32_t ip_end  = ETH_HEADER_LEN + layers->ip_total_len;

    if (slot->caplen < slot->wirelen) {
        l4_local.rejects_trunc++;                   /* cannot see it all    */
        wipe_from(slot, layers->payload_offset);
        return;
    }
    if (length > 0) {
        int csum = !g_gw.cfg.no_csum && !g_gw.cfg.zero_headers;
        uint16_t before = csum ? fold_sum(ones_sum(payload, length, 0)) : 0;
        pg_pkt_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        meta.l4_proto  = layers->ip_protocol;
        meta.tcp_flags = (uint8_t)(layers->tcp_flags & 0xFFu);
        memcpy(meta.src_ip, layers->src_ip, 4);
        memcpy(meta.dst_ip, layers->dst_ip, 4);
        meta.src_port  = layers->src_port;
        meta.dst_port  = layers->dst_port;
        meta.tcp_seq   = layers->tcp_seq;

        int policy = atomic_load_explicit(&g_gw.policy_id, memory_order_relaxed);
        if (policy < 0 || policy >= PG_POLICY_COUNT) {
            policy = PG_POLICY_STANDARD;
        }
        ctx->policy = &g_gw.policies[policy];
        uint64_t decode_before = l4_local.counts.decode_errors;
        uint64_t tls_before    = l4_local.counts.tls_dropped;
        l4_current = slot;
        pg_result_t result = pg_sanitize(ctx, &meta, payload, length);
        l4_current = NULL;
        if (result.wipe) {
            memset(payload, 0, length);
            atomic_fetch_add_explicit(&g_gw.wiped, 1, memory_order_relaxed);
            if (l4_local.counts.decode_errors == decode_before &&
                l4_local.counts.tls_dropped == tls_before) {
                l4_local.decode_extra++;            /* not counted by rules */
            }
        } else {
            gw_recent_add(slot, &result, policy);
        }
        if (csum && fold_sum(ones_sum(payload, length, 0)) != before) {
            recompute_l4_checksum(slot->data, layers);
        }
    }
    if (slot->caplen > ip_end) {                    /* padding / trailer    */
        memset(slot->data + ip_end, 0, slot->caplen - ip_end);
    }
    if (g_gw.cfg.zero_headers) {
        memset(slot->data, 0, layers->payload_offset);
    }
}

static void *layer4_thread(void *argument)
{
    (void)argument;
    pg_rules_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.policy  = &g_gw.policies[PG_POLICY_STANDARD];
    ctx.counts  = &l4_local.counts;
    ctx.flows   = flow_table;
    ctx.ml_hist = &l4_local.ml;
    ctx.on_ai   = l4_on_ai;

    uint64_t next = 0, available;
    while (wait_for_input(GW_ST_L4, next, &available, l4_publish)) {
        for (; next < available; next++) {
            l4_test_stall();
            gw_slot_t *slot = &g_gw.ring[next & g_gw.ring_mask];
            if (slot->verdict == GW_V_OK) {
                l4_process(slot, &ctx);
            }
            uint64_t now = pg_now_ns();
            uint64_t latency = now - slot->t_enq_ns;
            pg_lat_add(&l4_local.lat, latency);
            if (g_gw.lat_samples != NULL && g_gw.lat_count < GW_LAT_CSV_MAX) {
                g_gw.lat_samples[g_gw.lat_count++] =
                    latency > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)latency;
            }
            l4_local.frames++;
            l4_dirty = 1;
            stage_publish(GW_ST_L4, next + 1);
            bump_alive(GW_ST_L4);
            if (now - l4_last_publish >= GW_PUBLISH_NS) {
                l4_publish();
            }
        }
    }
    l4_publish();
    stage_exit(GW_ST_L4);
    return NULL;
}

/* ====================================================== WRITER THREAD == */
static uint64_t writer_last_flush;

static void writer_report(void)
{
    gw_files_update(roller.fd >= 0 ? roller.name : "", roller.files_written,
                    roller.bytes_total + roller.buf_used);
    atomic_store_explicit(&g_gw.write_errors, roller.write_errors, memory_order_relaxed);
}

/* Idle: push buffered records to disk so readers see them promptly. */
static void writer_idle(void)
{
    if (roller.buf_used > 0) {
        if (roll_flush(&roller) != 0) {
            /* error printed and counted by roll_flush */
        }
        writer_last_flush = pg_now_ns();
        writer_report();
    }
}

static void *writer_thread(void *argument)
{
    (void)argument;
    uint64_t next = 0, available, last_report = 0;
    while (wait_for_input(GW_ST_WR, next, &available, writer_idle)) {
        for (; next < available; next++) {
            gw_slot_t *slot = &g_gw.ring[next & g_gw.ring_mask];
            uint32_t record[4] = { slot->ts_sec, slot->ts_usec, slot->caplen, slot->wirelen };
            uint8_t header[16];
            memcpy(header, record, sizeof(header));
            if (slot->verdict != GW_V_IGNORED) {      /* --ignore-ports       */
                if (roll_write(&roller, header, slot->data, slot->caplen) == 0) {
                    atomic_fetch_add_explicit(&g_gw.frames_written, 1, memory_order_relaxed);
                }
                gw_tap_push(header, slot->data, slot->caplen);
            }
            /* FR-16: nothing of this frame stays in the ring */
            memset(slot->data, 0, slot->caplen);
            memset(&slot->layers, 0, sizeof(slot->layers));
            slot->caplen = slot->wirelen = 0;
            stage_publish(GW_ST_WR, next + 1);
            bump_alive(GW_ST_WR);

            uint64_t now = pg_now_ns();
            if (now - writer_last_flush >= 200000000ull) {
                writer_idle();
            }
            if (now - last_report >= 50000000ull) {
                last_report = now;
                writer_report();
            }
        }
    }
    roll_close_file(&roller);
    writer_report();
    stage_exit(GW_ST_WR);
    return NULL;
}

/* ============================================================ CONTROL == */
int gw_pipeline_alloc(void)
{
    uint32_t slots = g_gw.cfg.ring_slots;
    pthread_condattr_t cond_attr;

    g_gw.ring = calloc(slots, sizeof(gw_slot_t));
    drop_scratch = calloc(1, MAX_FRAME_BYTES);
    if (g_gw.ring == NULL || drop_scratch == NULL) {
        fprintf(stderr, "[privgw] out of memory: ring of %u slots (%zu bytes)\n",
                slots, (size_t)slots * sizeof(gw_slot_t));
        return -1;
    }
    memset(g_gw.ring, 0, (size_t)slots * sizeof(gw_slot_t));   /* touch now */
    g_gw.ring_mask = slots - 1u;

    flow_table = pg_flow_table_create();
    if (flow_table == NULL) {
        fprintf(stderr, "[privgw] cannot create the flow table\n");
        return -1;
    }
    g_gw.can_state = pg_can_state_create();
    if (g_gw.can_state == NULL) {
        fprintf(stderr, "[privgw] cannot create the CAN state\n");
        return -1;
    }
    if (g_gw.cfg.can_rules != NULL && gw_load_can_rules(g_gw.cfg.can_rules) != 0) {
        return -1;
    }
    roll_set_linktype(g_gw.linktype);
    if (g_gw.cfg.lat_csv != NULL) {
        g_gw.lat_samples = calloc(GW_LAT_CSV_MAX, sizeof(uint32_t));
        if (g_gw.lat_samples == NULL) {
            fprintf(stderr, "[privgw] out of memory: latency samples\n");
            return -1;
        }
    }
    pg_lat_reset(&l4_local.lat);
    pg_lat_reset(&l4_local.ml);

    if (pthread_condattr_init(&cond_attr) != 0 ||
        pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC) != 0) {
        fprintf(stderr, "[privgw] cannot set up condition variables\n");
        return -1;
    }
    for (int k = 0; k < GW_STAGES; k++) {
        gw_stage_t *stage = &g_gw.stage[k];
        stage->name = stage_names[k];
        if (pthread_mutex_init(&stage->lock, NULL) != 0 ||
            pthread_cond_init(&stage->cond, &cond_attr) != 0) {
            fprintf(stderr, "[privgw] cannot initialise stage %s\n", stage->name);
            return -1;
        }
    }
    check_pthread(pthread_condattr_destroy(&cond_attr), "pthread_condattr_destroy");

    if (roll_recover_dir(g_gw.cfg.out_dir, g_gw.cfg.quiet) < 0) {
        fprintf(stderr, "[privgw] warning: could not scan '%s' for leftover files\n",
                g_gw.cfg.out_dir);
    }
    if (roll_init(&roller, g_gw.cfg.out_dir, g_gw.cfg.rotate_bytes,
                  g_gw.cfg.keep_files, g_gw.cfg.quiet) != 0) {
        return -1;
    }
    return 0;
}

int gw_pipeline_start(void)
{
    static void *(*const bodies[GW_STAGES])(void *) =
        { capture_thread, layer2_thread, layer3_thread, layer4_thread, writer_thread };
    const int prios[GW_STAGES] = { g_gw.cfg.prio_cap, g_gw.cfg.prio_pipe,
                                   g_gw.cfg.prio_pipe, g_gw.cfg.prio_pipe,
                                   g_gw.cfg.prio_wr };
    /* consumers first, so nothing is produced before everyone listens */
    for (int k = GW_STAGES - 1; k >= 0; k--) {
        gw_stage_t *stage = &g_gw.stage[k];
        int result = gw_thread_create(&stage->thread, prios[k], bodies[k], NULL, stage->name);
        if (result != 0) {
            fprintf(stderr, "[privgw] cannot start thread %s: %s\n",
                    stage->name, strerror(result));
            return -1;
        }
        stage->started = 1;
    }
    return 0;
}

void gw_pipeline_join(void)
{
    stage_signal(&g_gw.stage[GW_ST_CAP]);          /* wake a waiting capture */
    for (int k = 0; k < GW_STAGES; k++) {
        if (g_gw.stage[k].started) {
            check_pthread(pthread_join(g_gw.stage[k].thread, NULL), "pthread_join");
            g_gw.stage[k].started = 0;
        }
    }
}

int gw_pipeline_finished(void)
{
    return atomic_load_explicit(&g_gw.stage[GW_ST_WR].exited, memory_order_acquire);
}

void gw_pipeline_free(void)
{
    roll_destroy(&roller);
    if (g_gw.ring != NULL) {
        memset(g_gw.ring, 0, (size_t)(g_gw.ring_mask + 1u) * sizeof(gw_slot_t));
        free(g_gw.ring);
        g_gw.ring = NULL;
    }
    if (drop_scratch != NULL) {
        memset(drop_scratch, 0, MAX_FRAME_BYTES);
        free(drop_scratch);
        drop_scratch = NULL;
    }
    if (flow_table != NULL) {
        pg_flow_table_destroy(flow_table);
        flow_table = NULL;
    }
    pg_can_state_destroy(g_gw.can_state);
    g_gw.can_state = NULL;
    free(g_gw.lat_samples);
    g_gw.lat_samples = NULL;
}

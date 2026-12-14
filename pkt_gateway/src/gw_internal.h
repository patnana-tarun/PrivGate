/*
 * gw_internal.h
 * ----------------------------------------------------------------------------
 * Private declarations shared by the files of the privgw gateway core:
 *
 *   privgw.c        command line, start-up, main loop (heartbeat, mirror),
 *                   signals, shutdown, summary
 *   gw_pipeline.c   the ring and the 5 persistent threads
 *                   (capture -> L2 -> L3 -> L4 -> writer)
 *   gw_state.c      gw_* API of gw_api.h: stats / recent / policy JSON,
 *                   clean-stream tap, --state-dir mirror
 *   pcap_roll.c     rolling clean pcap writer + .part recovery
 *
 * Raw frame bytes only ever live in gw_slot_t.data (and transiently in the
 * capture backends' kernel buffers); everything else holds clean data.
 * ----------------------------------------------------------------------------
 */
#ifndef GW_INTERNAL_H
#define GW_INTERNAL_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>
#include "../../common/pkt_layers.h"
#include "../../common/pg_rules.h"
#include "../../common/pg_policy.h"
#include "../../common/pg_lat.h"
#include "../../common/pg_can.h"
#include "capture.h"

/* ---------------------------------------------------------------- limits -- */
#define GW_DEFAULT_RING     1024u
#define GW_MAX_RING         16384u      /* 16384 x ~9.3 KB = ~150 MB           */
#define GW_WAIT_MS          100         /* longest condvar wait of a stage     */
#define GW_STALL_MS         250         /* stage silent this long = stuck      */
#define GW_RECENT_MAX       20
#define GW_RECENT_TEXT      240
#define GW_AI_KEY_MAX       48
#define GW_TAP_FRAMES       256u        /* clean frames kept for /dev/.../clean */
#define GW_LAT_CSV_MAX      2000000u    /* exact samples kept for --lat-csv    */
#define GW_PUBLISH_NS       20000000ull /* L4 publishes its counters every 20 ms */

/* Pipeline stages; stage k consumes what stage k-1 has finished. */
enum { GW_ST_CAP = 0, GW_ST_L2, GW_ST_L3, GW_ST_L4, GW_ST_WR, GW_STAGES };

/* Verdict of a frame as it moves through the layers. */
enum { GW_V_OK = 0, GW_V_L2, GW_V_L3, GW_V_L4,
       GW_V_IGNORED };     /* --ignore-ports: not stored, not tapped, wiped */

#define GW_MAX_IGNORE_PORTS 16
#define GW_POLICY_SAVE_FILE ".privgw-policy"   /* in out_dir, see gw_state.c */

/* ------------------------------------------------------------- config -- */
typedef struct {
    const char    *iface;          /* -i (live) or NULL                       */
    const char    *replay_path;    /* -r (replay) or NULL                     */
    const char    *can_spec;       /* --can SPEC (live CAN) or NULL           */
    can_opts_t     can_opts;       /* --can-bitrate/-osc/--can-active/...     */
    const char    *can_rules;      /* --can-rules FILE or NULL (built-ins)    */
    int            speed_real;     /* --speed real                            */
    int            replay_lossy;   /* --replay-lossy: drop when ring full     */
    const char    *out_dir;        /* -o                                      */
    uint64_t       rotate_bytes;   /* -s                                      */
    unsigned       keep_files;     /* -k (0 = keep all)                       */
    pg_policy_id_t policy;         /* --policy                                */
    int            prio_cap, prio_pipe, prio_wr, prio_rm;
    uint32_t       ring_slots;     /* --ring (power of two)                   */
    int            zero_headers;   /* --zero-headers                          */
    int            no_csum;        /* --no-csum                               */
    int            promisc;        /* --promisc                               */
    uint16_t       ignore_ports[GW_MAX_IGNORE_PORTS]; /* --ignore-ports       */
    int            ignore_count;   /* 0 = store every port                    */
    const char    *dev_dir;        /* --dev, NULL = none                      */
    const char    *state_dir;      /* --state-dir, NULL = none                */
    const char    *lat_csv;        /* --lat-csv, NULL = none                  */
    double         duration_s;     /* --duration (0 = until signal / EOF)     */
    int            quiet;          /* -q                                      */
} gw_config_t;

/* ---------------------------------------------------------- ring slot -- */
typedef struct {
    uint64_t       seq;            /* frame number, 0-based, capture order    */
    uint64_t       t_enq_ns;       /* pg_now_ns() when placed in the ring     */
    uint32_t       caplen;         /* bytes in data[]                          */
    uint32_t       wirelen;
    uint32_t       ts_sec, ts_usec;
    uint8_t        verdict;        /* GW_V_*                                  */
    uint8_t        status;         /* frame_status_t of the failing layer     */
    frame_layers_t layers;         /* filled by L2/L3/L4                      */
    uint8_t        data[MAX_FRAME_BYTES];
} gw_slot_t;

/* One pipeline stage (thread). done/alive are read by other threads. */
typedef struct {
    const char       *name;
    _Atomic uint64_t  done;        /* frames finished (capture: produced)     */
    _Atomic uint64_t  alive;       /* bumped on every loop turn, even idle    */
    atomic_int        exited;      /* 1 after the last frame was published    */
    pthread_mutex_t   lock;        /* guards sleeping on cond                 */
    pthread_cond_t    cond;        /* signalled when this stage's input grows */
    pthread_t         thread;
    int               started;
} gw_stage_t;

/* Counters owned by the L4 thread, published to gw_t.snap under snap_lock. */
typedef struct {
    pg_counts_t   counts;          /* from pg_sanitize                        */
    pg_lat_hist_t lat;             /* capture -> L4 done, ns                   */
    pg_lat_hist_t ml;              /* one pg_ml_score() call, ns               */
    uint64_t      rejects_l4;
    uint64_t      rejects_trunc;
    uint64_t      decode_extra;    /* wipes the rules did not count           */
    uint64_t      frames;          /* frames finished by L4                   */
    pg_can_counts_t can;           /* CAN link only (pg_can_sanitize)         */
} gw_l4_stats_t;

typedef struct {
    gw_config_t      cfg;
    capture_t        cap;
    uint32_t         linktype;     /* 1 Ethernet, 227 CAN (from the capture)  */
    pg_can_state_t  *can_state;    /* CAN link: ISO-TP / J1939 state + rules  */
    const char      *mode;         /* "live" / "replay"                       */
    char             source[64];   /* interface name or replay file basename  */
    uint64_t         start_ns;     /* pg_now_ns() at start                    */
    time_t           start_wall;

    gw_slot_t       *ring;
    uint32_t         ring_mask;
    gw_stage_t       stage[GW_STAGES];

    atomic_int       stop_capture; /* 1 = capture thread stops reading        */
    atomic_int       capture_error;/* 1 = capture failed (exit code 1)        */
    atomic_int       stall_l4;     /* SIGUSR1 test hook: L4 hangs ~3 s        */
    atomic_int       policy_id;    /* current pg_policy_id_t                  */
    pg_policy_t      policies[PG_POLICY_COUNT];

    /* simple counters, relaxed atomics */
    _Atomic uint64_t pkts, bytes;  /* frames placed in the ring, wire bytes   */
    _Atomic uint64_t drops_ring, drops_kernel;
    _Atomic uint64_t rejects_l2, rejects_l3;
    _Atomic uint64_t wiped;        /* frames with any part wiped (fail closed)*/
    _Atomic uint64_t frames_written, write_errors;
    _Atomic uint64_t ignored;      /* --ignore-ports frames, never stored     */

    gw_l4_stats_t    snap;         /* last published L4 counters (gw_state.c
                                      guards it with its snap_lock)          */

    uint32_t        *lat_samples;  /* --lat-csv, written by L4 only           */
    uint64_t         lat_count;    /* read by main only after join            */
} gw_t;

extern gw_t g_gw;

/* ----------------------------------------------------- gw_pipeline.c -- */
int  gw_pipeline_alloc(void);
void gw_pipeline_free(void);
int  gw_pipeline_start(void);       /* creates the 5 threads                  */
void gw_pipeline_join(void);        /* after stop_capture or EOF              */
int  gw_pipeline_finished(void);    /* 1 when the writer has exited           */
/* Create a thread at SCHED_RR priority prio (falls back to default
 * scheduling with ONE warning if refused). Returns 0 or an errno value. */
int  gw_thread_create(pthread_t *thread, int prio, void *(*fn)(void *),
                      void *arg, const char *name);
uint64_t gw_now_wall_ns(void);
/* Put the calling thread at SCHED_RR prio (same one-time warning). */
void gw_set_self_priority(int prio);

/* -------------------------------------------------------- gw_state.c -- */
int  gw_state_init(void);           /* allocates the clean tap                */
void gw_state_free(void);
/* Policy across supervisor restarts: every change is saved to
 * out_dir/.privgw-policy; a restarted gateway (PRIVGW_RESTARTS > 0) applies
 * it instead of --policy, so a crash never falls back to a weaker policy
 * than the one an operator chose. A fresh start uses --policy. */
int  gw_policy_restore(void);       /* 1 restored, 0 not a restart / no file  */
void gw_policy_save(void);          /* best effort, warns once on failure     */
/* policy: the policy the frame was masked under (shown per item in recent) */
void gw_recent_add(const gw_slot_t *slot, const pg_result_t *res, int policy);
void gw_can_recent_add(const gw_slot_t *slot, const pg_can_result_t *res, int policy);
static inline int gw_is_can(void) { return g_gw.linktype == PG_LINKTYPE_CAN; }
void gw_ai_add(uint32_t ts_sec, uint32_t ts_usec, const uint8_t *key,
               uint32_t key_len, uint32_t value_len, double score, int masked);
void gw_tap_push(const uint8_t rec_hdr[16], const uint8_t *data, uint32_t len);
void gw_files_update(const char *current, uint64_t written, uint64_t bytes);
void gw_snap_publish(const gw_l4_stats_t *l4);
/* Linux mirror: write stats/recent/policy into dir, apply external policy
 * edits. Called by the main loop every 250 ms. */
void gw_mirror_tick(const char *dir);

#endif /* GW_INTERNAL_H */

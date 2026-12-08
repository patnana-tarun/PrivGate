/*
 * pkt_common.h
 * ----------------------------------------------------------------------------
 * Shared message definitions for the "Network Packet Header Stripper &
 * Payload Sanitizer" QNX project.
 *
 * BOTH the client and the server include this file, so every structure that
 * travels over QNX message passing is defined exactly once (requirement 5).
 *
 * Wire layout of a SUBMIT request  (client -> server, 3-part IOV via MsgSendv)
 *   iov[0]  submit_msg_t                         fixed-size request header
 *   iov[1]  frame_desc_t  x frame_count          per-frame index table
 *   iov[2]  uint8_t       x blob_bytes           raw Ethernet frames, packed
 *
 * Wire layout of a FETCH reply     (server -> client, 3-part IOV via MsgReplyv)
 *   iov[0]  result_hdr_t                         summary + rejected bitmask
 *   iov[1]  frame_desc_t  x frame_count          same table, server fields set
 *   iov[2]  uint8_t       x blob_bytes           sanitized frames (same offsets)
 *
 * Protocol sequence
 *   1. client: name_open(SERVER_NAME)            (retry up to 10 s)
 *      client: MsgRegisterEvent(pulse event)     (event the server fires)
 *   2. client: MsgSendv(SUBMIT)  -> server replies at once with submit_reply_t
 *   3. server: 3 threads (L2 Ethernet, L3 IPv4, L4 TCP/UDP) strip + sanitize
 *   4. server: MsgDeliverEvent(PULSE_CODE_JOB_DONE, value = job id + rejects)
 *   5. client: MsgSendv(FETCH)   -> server replies with result (IOV)
 * ----------------------------------------------------------------------------
 */
#ifndef PKT_COMMON_H
#define PKT_COMMON_H

#include <stdint.h>
#include <signal.h>                 /* struct sigevent                       */

#ifdef __QNX__
#include <sys/iomsg.h>              /* _IO_MAX                               */
#include <sys/neutrino.h>           /* _PULSE_CODE_MINAVAIL                  */
#else
/* Host-side (Linux) unit tests only: stand-ins for QNX constants. */
#define _IO_MAX               0x1FF
#define _PULSE_CODE_MINAVAIL  0
#endif

/* ---------------------------------------------------------------- limits -- */
#define SERVER_NAME               "pkt_sanitizer"  /* name_attach/name_open   */
#define CONNECT_TIMEOUT_SEC       10               /* requirement 7           */
#define CONNECT_RETRY_INTERVAL_MS 500

#define MIN_PAYLOAD_BYTES   (64u * 1024u)    /* requirement 4: >= 64 KB       */
#define MAX_BATCH_BYTES     (1024u * 1024u)  /* upper bound on frame blob     */
#define MAX_FRAMES          2048u            /* frames per batch              */
#define MAX_FRAME_BYTES     9216u            /* allows jumbo frames           */
#define FRAME_ALIGN_BYTES   8u               /* each frame starts 8-aligned   */
#define BITMASK_BYTES       (MAX_FRAMES / 8u)

/* --------------------------------------------------------- message types -- */
/* Must be above _IO_MAX: a name_attach() channel also receives system
 * messages (_IO_CONNECT on name_open, etc.) which use the low values. */
typedef enum {
    MSG_SUBMIT_FRAMES = _IO_MAX + 1,  /* client sends frames for processing  */
    MSG_FETCH_RESULT  = _IO_MAX + 2   /* client collects processed frames    */
} msg_type_t;

/* Pulse code the server uses in MsgDeliverEvent() when a job is finished. */
#define PULSE_CODE_JOB_DONE  (_PULSE_CODE_MINAVAIL + 1)

/* A pulse value is only 32 bits: upper 16 = job id, lower 16 = rejected
 * frame count. The full bitmask is fetched with MSG_FETCH_RESULT.
 * NOTE: the client must call SIGEV_MAKE_UPDATEABLE() on its event before
 * MsgRegisterEvent(), otherwise the server cannot set this value. */
#define PULSE_VALUE_PACK(job_id, rejected) \
        ((int)((((uint32_t)(job_id) & 0xFFFFu) << 16) | ((uint32_t)(rejected) & 0xFFFFu)))
#define PULSE_VALUE_JOB_ID(value)    ((uint16_t)(((uint32_t)(value) >> 16) & 0xFFFFu))
#define PULSE_VALUE_REJECTED(value)  ((uint16_t)((uint32_t)(value) & 0xFFFFu))

/* ------------------------------------------------- per-frame status codes -- */
/* Written by the server into frame_desc_t.status. Anything other than
 * FRAME_OK also sets the frame's bit in result_hdr_t.rejected_bitmask. */
typedef enum {
    FRAME_OK = 0,              /* all 3 layers valid, headers zeroed          */
    FRAME_ERR_TOO_SHORT,       /* shorter than Ethernet + IPv4 minimum        */
    FRAME_ERR_NOT_IPV4,        /* L2: EtherType is not 0x0800 (ARP, IPv6...)  */
    FRAME_ERR_IP_HEADER,       /* L3: bad version or IHL                      */
    FRAME_ERR_IP_CHECKSUM,     /* L3: IPv4 header checksum mismatch           */
    FRAME_ERR_IP_LENGTH,       /* L3: total length inconsistent with frame    */
    FRAME_ERR_L4_UNSUPPORTED,  /* L4: not TCP (6) or UDP (17)                 */
    FRAME_ERR_L4_HEADER,       /* L4: bad TCP data offset / UDP length        */
    FRAME_STATUS_COUNT
} frame_status_t;

/* Client-side flags in frame_desc_t.client_flags. */
#define FRAME_FLAG_TRUNCATED   0x01u  /* capture snaplen cut the frame short   */
#define FRAME_FLAG_REPEATED    0x02u  /* copy of an earlier frame (padding up
                                         to MIN_PAYLOAD_BYTES)                 */

/* ------------------------------------------------------ frame descriptor -- */
/* One entry per frame. Exactly 32 bytes, no implicit padding. */
typedef struct {
    /* --- filled by the client --- */
    uint32_t blob_offset;     /* where the frame starts inside the blob       */
    uint32_t captured_len;    /* bytes present in the blob                    */
    uint32_t original_len;    /* length on the wire (from pcap)               */
    uint32_t ts_sec;          /* capture timestamp, seconds                   */
    uint32_t ts_frac;         /* microseconds or nanoseconds (see batch)      */
    /* --- filled by the server --- */
    uint16_t status;          /* frame_status_t                               */
    uint16_t headers_len;     /* header bytes zeroed so far (L2+L3+L4)      */
    uint32_t payload_len;     /* application payload bytes after headers      */
    uint16_t masked_fields;   /* sensitive items masked in this payload       */
    uint8_t  l4_protocol;     /* 6 = TCP, 17 = UDP, 0 = unknown               */
    uint8_t  client_flags;    /* FRAME_FLAG_*                                 */
} frame_desc_t;

_Static_assert(sizeof(frame_desc_t) == 32, "frame_desc_t must be 32 bytes");

/* ------------------------------------------------------------- messages -- */
typedef struct {
    uint16_t        type;          /* MSG_SUBMIT_FRAMES                       */
    uint16_t        frame_count;   /* entries in iov[1]                       */
    uint32_t        blob_bytes;    /* size of iov[2]                          */
    int32_t         showcase_index;/* frame the server logs layer by layer,
                                      -1 = none (0-based index)               */
    struct sigevent done_event;    /* registered event fired on completion    */
} submit_msg_t;

typedef struct {
    int32_t  status;               /* EOK, or errno value on rejection        */
    uint32_t job_id;               /* use in MSG_FETCH_RESULT                 */
} submit_reply_t;

typedef struct {
    uint16_t type;                 /* MSG_FETCH_RESULT                        */
    uint16_t reserved;
    uint32_t job_id;
} fetch_msg_t;

typedef struct {
    int32_t  status;               /* EOK, or errno (e.g. job not finished)   */
    uint32_t job_id;
    uint16_t frame_count;
    uint16_t rejected_count;       /* number of bits set in the bitmask       */
    uint32_t blob_bytes;
    uint32_t total_masked_fields;  /* sum of masked_fields over all frames    */
    uint32_t worker_thread_count;  /* how many workers processed the job      */
    uint8_t  rejected_bitmask[BITMASK_BYTES]; /* bit i set = frame i rejected */
} result_hdr_t;

/* ------------------------------------------------------ bitmask helpers -- */
static inline void bitmask_set(uint8_t *bitmask, uint32_t frame_index)
{
    bitmask[frame_index >> 3] |= (uint8_t)(1u << (frame_index & 7u));
}

static inline int bitmask_test(const uint8_t *bitmask, uint32_t frame_index)
{
    return (bitmask[frame_index >> 3] >> (frame_index & 7u)) & 1u;
}

/* Human-readable text for a frame_status_t (for client/server logs). */
static inline const char *frame_status_text(uint16_t status)
{
    static const char *const status_names[FRAME_STATUS_COUNT] = {
        "OK", "too short", "not IPv4", "bad IP header", "bad IP checksum",
        "bad IP length", "L4 not TCP/UDP", "bad L4 header"
    };
    return (status < FRAME_STATUS_COUNT) ? status_names[status] : "unknown";
}

#endif /* PKT_COMMON_H */

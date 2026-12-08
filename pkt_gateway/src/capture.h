/*
 * capture.h
 * ----------------------------------------------------------------------------
 * One small interface in front of every frame source of the gateway:
 *
 *   capture_replay.c   classic pcap file (any OS), --speed max|real
 *   capture_linux.c    live, AF_PACKET raw socket            (Linux only)
 *   capture_bpf.c      live, FreeBSD-style /dev/bpf on io-sock (QNX 8.0)
 *
 * The capture thread calls next() with the buffer of a free ring slot, so a
 * frame is copied exactly once (kernel or file -> ring). next() never blocks
 * for more than ~100 ms, so the capture thread can show it is alive and
 * notice a stop request.
 * ----------------------------------------------------------------------------
 */
#ifndef CAPTURE_H
#define CAPTURE_H

#include <stdint.h>

/* Return codes of capture_t.next(). */
#define CAP_FRAME     1    /* one frame stored in buf                         */
#define CAP_TIMEOUT   0    /* nothing this time (timeout, signal, skipped)    */
#define CAP_ERROR   (-1)   /* fatal error, message already printed            */
#define CAP_EOF     (-2)   /* replay finished                                 */

typedef struct {
    uint32_t caplen;       /* bytes stored in buf (<= buffer size)            */
    uint32_t wirelen;      /* length on the wire (>= caplen)                  */
    uint32_t ts_sec;       /* capture time, UNIX seconds                      */
    uint32_t ts_usec;      /* microseconds                                    */
} cap_frame_t;

typedef struct capture {
    const char *kind;      /* "replay" or "live"                              */
    int         lossless;  /* 1 = capture thread waits when the ring is full
                              (replay); 0 = it drops the frame (live)          */
    /* Read the next frame into buf[0, size). */
    int       (*next)(struct capture *cap, uint8_t *buf, uint32_t size,
                      cap_frame_t *frame);
    /* Frames the kernel dropped so far (cumulative), 0 for replay. */
    uint64_t  (*kernel_drops)(struct capture *cap);
    void      (*close)(struct capture *cap);
    void       *impl;      /* backend state                                   */
} capture_t;

/* Open a classic pcap (both byte orders, us or ns timestamps, Ethernet).
 * speed_real = 1 paces frames by their timestamps. 0 or -1 (printed). */
int capture_open_replay(capture_t *cap, const char *path, int speed_real);

/* Open live capture on an interface (AF_PACKET on Linux, /dev/bpf on QNX).
 * Returns 0 or -1 with a clear message (e.g. "needs root"). */
int capture_open_live(capture_t *cap, const char *ifname, int promisc);

#endif /* CAPTURE_H */

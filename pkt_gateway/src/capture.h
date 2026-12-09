/*
 * capture.h
 * ----------------------------------------------------------------------------
 * One small interface in front of every frame source of the gateway:
 *
 *   capture_replay.c   classic pcap file (any OS), --speed max|real
 *   capture_linux.c    live, AF_PACKET raw socket            (Linux only)
 *   capture_bpf.c      live, FreeBSD-style /dev/bpf on io-sock (QNX 8.0)
 *   capture_can.c      live CAN (--can SPEC), dispatches to:
 *     capture_socketcan.c  Linux SocketCAN (vcan0, can0)            (Linux)
 *     capture_qnxcan.c     QNX CAN driver mailbox /dev/canN/rxM      (QNX)
 *     capture_mcp2515.c    MCP2515 on the Pi's SPI0, listen-only,
 *                          driven directly (no driver)   (QNX, Linux/Pi)
 *     capture_can.c        slcan serial adapter (CANable), any OS
 *
 * Every source states its link type: 1 = Ethernet frames, 227 =
 * LINKTYPE_CAN_SOCKETCAN records (8-byte header + data, common/pg_can.h).
 * The capture thread calls next() with the buffer of a free ring slot, so a
 * frame is copied exactly once (kernel or file -> ring). next() never blocks
 * for more than ~100 ms, so the capture thread can show it is alive and
 * notice a stop request.
 * ----------------------------------------------------------------------------
 */
#ifndef CAPTURE_H
#define CAPTURE_H

#include <stdint.h>
#include <stddef.h>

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
    uint32_t    linktype;  /* 1 Ethernet, 227 CAN (LINKTYPE_CAN_SOCKETCAN)    */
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

/* ------------------------------------------------------------------ CAN -- */
typedef struct {
    uint32_t bitrate;      /* bit/s (default 500000)                          */
    uint32_t osc_hz;       /* MCP2515 crystal (default 16 MHz, Waveshare HAT)  */
    uint32_t spi_div;      /* BCM2711 SPI0 clock divider (default 64)         */
    int      listen_only;  /* 1 (default) = never ACK or transmit: passive tap */
    int      acker_ch;     /* mcp2515: other HAT channel as ACK-giver, -1 none */
    const char *tx_file;   /* mcp2515: other channel sends these slcan lines   */
    uint32_t tx_rate;      /* --can-tx frames per second (default 200)         */
} can_opts_t;

/* Open live CAN capture. spec:
 *   vcan0 / can0          Linux SocketCAN interface
 *   /dev/can1/rx0 | can1  QNX CAN driver mailbox (e.g. can-mcp2515 -m raw)
 *   mcp2515:0 | mcp2515:1 MCP2515 on SPI0 CE0 / CE1, driven directly
 *   slcan:/dev/ttyACM0    slcan serial adapter (QNX: /dev/serusb1)
 * Frames come out as LINKTYPE_CAN_SOCKETCAN records. 0 or -1 (printed). */
int capture_open_can(capture_t *cap, const char *spec, const can_opts_t *opts);

/* Backends (each prints a clear message and returns -1 where unsupported). */
int capture_open_socketcan(capture_t *cap, const char *ifname, const can_opts_t *opts);
int capture_open_qnxcan(capture_t *cap, const char *path, const can_opts_t *opts);
int capture_open_mcp2515(capture_t *cap, int channel, const can_opts_t *opts);
int capture_open_slcan(capture_t *cap, const char *tty, const can_opts_t *opts);

/* Build a LINKTYPE_CAN_SOCKETCAN record (16 bytes classic, 72 FD) in buf with
 * a host timestamp. Returns 0, or -1 if it does not fit / len invalid. */
int can_make_record(uint8_t *buf, uint32_t size, uint32_t id, int ext, int rtr,
                    const uint8_t *data, uint8_t len, int fd, cap_frame_t *frame);
/* Parse one slcan frame line (no '\r'); exposed for tests. 0 or -1. */
int slcan_parse_line(const char *line, size_t n, uint32_t *id, int *ext, int *rtr,
                     int *fd, uint8_t *data, uint8_t *len);

#endif /* CAPTURE_H */

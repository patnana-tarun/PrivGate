/*
 * capture_qnxcan.c
 * ----------------------------------------------------------------------------
 * Live CAN capture on QNX 8.0 through a CAN driver built on the QNX CAN
 * library (libcan, package com.qnx.qnx800.target.connectivity.can), e.g. the
 * can-mcp2515 sample driver for the Pi 4 + Waveshare 2-CH CAN HAT:
 *
 *   can-mcp2515 -m raw -s /dev/io-spi/spi0/dev0 -c 16000000 -g 23 -u 1
 *   privgw --can /dev/can1/rx0            (or just --can can1)
 *
 * The receive mailbox is opened, its message id / filter set to 0 / 0 (as
 * in the QNX quick start: accept every id), and frames are fetched with
 * devctl(CAN_DEVCTL_RX_FRAME_RAW_NOBLOCK), which returns the whole CAN_MSG
 * (id, length, data, extended / remote flags). If the driver is not in raw
 * mode, CAN_DEVCTL_READ_CANMSG_EXT on a non-blocking descriptor is used.
 * A plain read() would only return the payload, without the id.
 *
 * Limits of this path (documented QNX API): classic CAN only (CAN_MSG holds
 * 8 data bytes), no listen-only switch - the driver keeps the MCP2515 in
 * normal mode, so the HAT ACKs frames. For a passive tap use
 * --can mcp2515:N (capture_mcp2515.c). Timestamps are taken by the host.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <string.h>
#include "capture.h"

#ifdef __QNX__
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/can_dcmd.h>
#include "../../common/pg_can.h"
#include "../../common/pg_lat.h"

#define QCAN_POLL_NS      1000000L         /* 1 ms between empty polls        */
#define QCAN_WINDOW_NS    100000000ull     /* next() returns within 100 ms    */

typedef struct {
    int  fd;
    int  raw;                              /* 1 = RX_FRAME_RAW_NOBLOCK works   */
    char path[128];
} qcan_t;

static int qcan_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    qcan_t *q = cap->impl;
    uint64_t start = pg_now_ns();
    for (;;) {
        struct can_msg msg;
        memset(&msg, 0, sizeof(msg));
        int rc = devctl(q->fd, q->raw ? CAN_DEVCTL_RX_FRAME_RAW_NOBLOCK
                                      : CAN_DEVCTL_READ_CANMSG_EXT,
                        &msg, sizeof(msg), NULL);
        if (rc == EOK) {
            uint32_t id = msg.mid;
            int ext = msg.ext.is_extended_mid ? 1 : 0;
            if (ext) {
                id &= PG_CAN_EFF_MASK;
            } else if (id > PG_CAN_SFF_MASK) {
                id = (id >> 18) & PG_CAN_SFF_MASK;     /* SID in bits 18..28 */
            }
            uint8_t len = msg.len > 8u ? 8u : msg.len;
            int made = can_make_record(buf, size, id, ext, msg.ext.is_remote_frame ? 1 : 0,
                                       msg.dat, len, 0, frame);
            memset(&msg, 0, sizeof(msg));
            return made == 0 ? CAP_FRAME : CAP_TIMEOUT;
        }
        if (rc != EAGAIN && rc != EWOULDBLOCK && rc != EINTR) {
            if (q->raw && (rc == ENOTSUP || rc == EINVAL || rc == ENOSYS || rc == ENOTTY)) {
                fprintf(stderr, "[qnxcan] %s: raw frame mode not available (%s); using "
                        "CAN_DEVCTL_READ_CANMSG_EXT (start the driver with -m raw)\n",
                        q->path, strerror(rc));
                q->raw = 0;
                continue;
            }
            fprintf(stderr, "[qnxcan] devctl on %s: %s\n", q->path, strerror(rc));
            return CAP_ERROR;
        }
        if (pg_now_ns() - start >= QCAN_WINDOW_NS) {
            return CAP_TIMEOUT;
        }
        struct timespec pause = { 0, QCAN_POLL_NS };
        nanosleep(&pause, NULL);
    }
}

static uint64_t qcan_drops(capture_t *cap)
{
    (void)cap;
    return 0;                              /* not exposed by the client API    */
}

static void qcan_close(capture_t *cap)
{
    qcan_t *q = cap->impl;
    if (q == NULL) {
        return;
    }
    if (q->fd >= 0 && close(q->fd) != 0) {
        fprintf(stderr, "[qnxcan] close: %s\n", strerror(errno));
    }
    free(q);
    cap->impl = NULL;
}

int capture_open_qnxcan(capture_t *cap, const char *path, const can_opts_t *opts)
{
    memset(cap, 0, sizeof(*cap));
    qcan_t *q = calloc(1, sizeof(*q));
    if (q == NULL) {
        fprintf(stderr, "[qnxcan] out of memory\n");
        return -1;
    }
    if (strncmp(path, "/dev/", 5) == 0) {
        snprintf(q->path, sizeof(q->path), "%s", path);
    } else {
        snprintf(q->path, sizeof(q->path), "/dev/%s/rx0", path);   /* "can1"  */
    }
    q->fd = open(q->path, O_RDWR | O_NONBLOCK);
    if (q->fd < 0) {
        fprintf(stderr, "[qnxcan] cannot open %s: %s. Start the driver first, e.g. "
                "sh tools/can/can_qnx_up.sh driver\n", q->path, strerror(errno));
        free(q);
        return -1;
    }
    uint32_t zero = 0;
    int rc = devctl(q->fd, CAN_DEVCTL_SET_MID, &zero, sizeof(zero), NULL);
    if (rc == EOK) {
        rc = devctl(q->fd, CAN_DEVCTL_SET_MFILTER, &zero, sizeof(zero), NULL);
    }
    if (rc != EOK) {
        fprintf(stderr, "[qnxcan] %s: could not open the id filter (%s); only the "
                "mailbox's own id may arrive\n", q->path, strerror(rc));
    }
    q->raw = 1;
    printf("[qnxcan] %s: driver bit rate applies (asked %u bit/s); the QNX CAN API has no "
           "listen-only switch%s\n", q->path, opts->bitrate,
           opts->listen_only ? ", so this tap is NOT passive: use --can mcp2515:N for that" : "");
    cap->kind         = "live";
    cap->linktype     = PG_LINKTYPE_CAN;
    cap->lossless     = 0;
    cap->next         = qcan_next;
    cap->kernel_drops = qcan_drops;
    cap->close        = qcan_close;
    cap->impl         = q;
    return 0;
}

#else  /* !__QNX__ */

int capture_open_qnxcan(capture_t *cap, const char *path, const can_opts_t *opts)
{
    (void)opts;
    memset(cap, 0, sizeof(*cap));
    fprintf(stderr, "[qnxcan] '%s': the QNX CAN driver API exists only on QNX\n", path);
    return -1;
}

#endif

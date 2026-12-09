/*
 * capture_socketcan.c
 * ----------------------------------------------------------------------------
 * Live CAN capture on Linux: a raw SocketCAN socket (PF_CAN / CAN_RAW) bound
 * to one interface (vcan0 for the laptop demo, can0 for a real adapter).
 *
 *   - CAN FD frames accepted (CAN_RAW_FD_FRAMES); classic frames give 16-byte
 *     records, FD frames 72-byte records, like `candump -l` / Wireshark
 *   - error frames delivered too (CAN_RAW_ERR_FILTER = all), kept as such
 *   - kernel timestamp (SO_TIMESTAMP), kernel drop counter (SO_RXQ_OVFL)
 *   - 100 ms receive timeout (SO_RCVTIMEO), so next() never blocks longer
 *   - the socket never transmits. Listen-only is a property of the
 *     interface: `ip link set can0 type can bitrate 500000 listen-only on`
 *     (tools/can/can_linux_up.sh); a vcan has no bus to disturb.
 * The kernel's struct can_frame keeps the id in HOST order; the record wants
 * it big-endian (pg_can_put_header does that).
 * ----------------------------------------------------------------------------
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <string.h>
#include "capture.h"

#ifdef __linux__
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include "../../common/pg_can.h"

#ifndef SO_RXQ_OVFL
#define SO_RXQ_OVFL 40
#endif

typedef struct {
    int      fd;
    uint64_t drops;
    char     ifname[IFNAMSIZ];
} scan_t;

static int scan_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    scan_t *scan = cap->impl;
    struct canfd_frame cf;
    struct iovec iov = { &cf, sizeof(cf) };
    char control[CMSG_SPACE(sizeof(struct timeval)) + CMSG_SPACE(sizeof(uint32_t)) + 64];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov        = &iov;
    msg.msg_iovlen     = 1;
    msg.msg_control    = control;
    msg.msg_controllen = sizeof(control);

    ssize_t got = recvmsg(scan->fd, &msg, 0);
    if (got < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return CAP_TIMEOUT;
        }
        if (errno == ENETDOWN) {
            return CAP_TIMEOUT;                       /* interface down       */
        }
        fprintf(stderr, "[socketcan] recvmsg on %s: %s\n", scan->ifname, strerror(errno));
        return CAP_ERROR;
    }
    if (got != CAN_MTU && got != CANFD_MTU) {
        return CAP_TIMEOUT;                           /* CAN XL / unknown     */
    }
    int fd = got == CANFD_MTU;
    uint32_t reclen = fd ? PG_CAN_FD_MTU : PG_CAN_MTU;
    if (size < reclen) {
        return CAP_TIMEOUT;
    }
    struct timeval tv = { 0, 0 };
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_TIMESTAMP) {
            memcpy(&tv, CMSG_DATA(c), sizeof(tv));
        } else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_RXQ_OVFL) {
            uint32_t dropped;
            memcpy(&dropped, CMSG_DATA(c), sizeof(dropped));
            scan->drops = dropped;                    /* cumulative           */
        }
    }
    canid_t word = cf.can_id;
    uint32_t id  = (word & CAN_EFF_FLAG) ? (word & CAN_EFF_MASK) : (word & CAN_SFF_MASK);
    uint8_t len  = cf.len > (fd ? 64u : 8u) ? (fd ? 64u : 8u) : cf.len;
    uint8_t flags = fd ? (uint8_t)((cf.flags & (CANFD_BRS | CANFD_ESI)) | PG_CANFD_FDF) : 0;
    pg_can_put_header(buf, id, (word & CAN_EFF_FLAG) != 0, (word & CAN_RTR_FLAG) != 0,
                      (word & CAN_ERR_FLAG) != 0, len, flags);
    if (!fd) {
        buf[7] = cf.__res1;                           /* len8_dlc (9..15)     */
    }
    memset(buf + PG_CAN_HDR_LEN, 0, reclen - PG_CAN_HDR_LEN);
    memcpy(buf + PG_CAN_HDR_LEN, cf.data, len);
    memset(&cf, 0, sizeof(cf));                       /* raw copy gone        */
    if (tv.tv_sec == 0) {
        gettimeofday(&tv, NULL);
    }
    frame->caplen  = reclen;
    frame->wirelen = reclen;
    frame->ts_sec  = (uint32_t)tv.tv_sec;
    frame->ts_usec = (uint32_t)tv.tv_usec;
    return CAP_FRAME;
}

static uint64_t scan_drops(capture_t *cap)
{
    return ((scan_t *)cap->impl)->drops;
}

static void scan_close(capture_t *cap)
{
    scan_t *scan = cap->impl;
    if (scan == NULL) {
        return;
    }
    if (scan->fd >= 0 && close(scan->fd) != 0) {
        fprintf(stderr, "[socketcan] close: %s\n", strerror(errno));
    }
    free(scan);
    cap->impl = NULL;
}

int capture_open_socketcan(capture_t *cap, const char *ifname, const can_opts_t *opts)
{
    memset(cap, 0, sizeof(*cap));
    unsigned index = if_nametoindex(ifname);
    if (index == 0) {
        fprintf(stderr, "[socketcan] no CAN interface '%s' (%s). Laptop demo: "
                "sudo sh tools/can/can_linux_up.sh vcan0\n", ifname, strerror(errno));
        return -1;
    }
    scan_t *scan = calloc(1, sizeof(*scan));
    if (scan == NULL) {
        fprintf(stderr, "[socketcan] out of memory\n");
        return -1;
    }
    snprintf(scan->ifname, sizeof(scan->ifname), "%s", ifname);
    scan->fd = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    if (scan->fd < 0) {
        fprintf(stderr, "[socketcan] socket(PF_CAN): %s (modprobe can_raw)\n", strerror(errno));
        free(scan);
        return -1;
    }
    int on = 1;
    can_err_mask_t errs = CAN_ERR_MASK;
    struct timeval timeout = { 0, 100000 };
    if (setsockopt(scan->fd, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &on, sizeof(on)) != 0) {
        fprintf(stderr, "[socketcan] CAN FD frames not available (%s): classic only\n",
                strerror(errno));
    }
    if (setsockopt(scan->fd, SOL_CAN_RAW, CAN_RAW_ERR_FILTER, &errs, sizeof(errs)) != 0 ||
        setsockopt(scan->fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof(on)) != 0 ||
        setsockopt(scan->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        fprintf(stderr, "[socketcan] setsockopt: %s\n", strerror(errno));
    }
    if (setsockopt(scan->fd, SOL_SOCKET, SO_RXQ_OVFL, &on, sizeof(on)) != 0) {
        fprintf(stderr, "[socketcan] no drop counter (SO_RXQ_OVFL): %s\n", strerror(errno));
    }
    struct sockaddr_can addr;
    memset(&addr, 0, sizeof(addr));
    addr.can_family  = AF_CAN;
    addr.can_ifindex = (int)index;
    if (bind(scan->fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "[socketcan] bind %s: %s\n", ifname, strerror(errno));
        if (close(scan->fd) != 0) {
            fprintf(stderr, "[socketcan] close: %s\n", strerror(errno));
        }
        free(scan);
        return -1;
    }
    if (strncmp(ifname, "vcan", 4) != 0) {
        printf("[socketcan] %s: bit rate and %s mode are set on the interface "
               "(tools/can/can_linux_up.sh %s %u%s)\n", ifname,
               opts->listen_only ? "listen-only" : "normal", ifname, opts->bitrate,
               opts->listen_only ? "" : " active");
    }
    cap->kind         = "live";
    cap->linktype     = PG_LINKTYPE_CAN;
    cap->lossless     = 0;
    cap->next         = scan_next;
    cap->kernel_drops = scan_drops;
    cap->close        = scan_close;
    cap->impl         = scan;
    return 0;
}

#else  /* !__linux__ */

int capture_open_socketcan(capture_t *cap, const char *ifname, const can_opts_t *opts)
{
    (void)opts;
    memset(cap, 0, sizeof(*cap));
    fprintf(stderr, "[socketcan] '%s': SocketCAN is Linux only; on QNX use "
            "--can mcp2515:0, /dev/can1/rx0 or slcan:/dev/serusb1\n", ifname);
    return -1;
}

#endif

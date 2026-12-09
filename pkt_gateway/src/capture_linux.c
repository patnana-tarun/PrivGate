/*
 * capture_linux.c
 * ----------------------------------------------------------------------------
 * Live capture on Linux (laptop tests, CI): AF_PACKET raw socket bound to
 * one interface.
 *
 *   - socket created with protocol 0 and bound with ETH_P_ALL, so no frame
 *     of another interface can slip in between socket() and bind()
 *   - 100 ms receive timeout (SO_RCVTIMEO) keeps the capture thread alive
 *   - MSG_TRUNC gives the true wire length of frames longer than the slot
 *   - on loopback every frame is seen twice (outgoing + incoming); the
 *     PACKET_OUTGOING copy is skipped (and zeroed)
 *   - kernel drops: PACKET_STATISTICS (reset on every read, so accumulated)
 *   - --promisc: PACKET_ADD_MEMBERSHIP / PACKET_MR_PROMISC
 * Needs root or CAP_NET_RAW.
 * ----------------------------------------------------------------------------
 */
#ifdef __linux__
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include "capture.h"

typedef struct {
    int      fd;
    int      is_loopback;
    uint64_t drops;               /* accumulated tp_drops                    */
} linux_cap_t;

static int linux_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    linux_cap_t *live = cap->impl;
    struct sockaddr_ll from;
    socklen_t from_len = sizeof(from);

    ssize_t got = recvfrom(live->fd, buf, size, MSG_TRUNC,
                           (struct sockaddr *)&from, &from_len);
    if (got < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return CAP_TIMEOUT;
        }
        fprintf(stderr, "[live] recvfrom: %s\n", strerror(errno));
        return CAP_ERROR;
    }
    uint32_t stored = (uint32_t)got < size ? (uint32_t)got : size;
    if (live->is_loopback && from.sll_pkttype == PACKET_OUTGOING) {
        memset(buf, 0, stored);                /* duplicate: wipe, skip     */
        return CAP_TIMEOUT;
    }
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        now.tv_sec = 0;
        now.tv_nsec = 0;
    }
    frame->caplen  = stored;
    frame->wirelen = (uint32_t)got;
    frame->ts_sec  = (uint32_t)now.tv_sec;
    frame->ts_usec = (uint32_t)(now.tv_nsec / 1000);
    return CAP_FRAME;
}

static uint64_t linux_drops(capture_t *cap)
{
    linux_cap_t *live = cap->impl;
    struct tpacket_stats stats;
    socklen_t length = sizeof(stats);
    if (getsockopt(live->fd, SOL_PACKET, PACKET_STATISTICS, &stats, &length) == 0) {
        live->drops += stats.tp_drops;
    }
    return live->drops;
}

static void linux_close(capture_t *cap)
{
    linux_cap_t *live = cap->impl;
    if (live == NULL) {
        return;
    }
    if (live->fd >= 0 && close(live->fd) != 0) {
        fprintf(stderr, "[live] close: %s\n", strerror(errno));
    }
    free(live);
    cap->impl = NULL;
}

int capture_open_live(capture_t *cap, const char *ifname, int promisc)
{
    memset(cap, 0, sizeof(*cap));
    if (strlen(ifname) >= IFNAMSIZ) {
        fprintf(stderr, "[live] interface name '%s' too long\n", ifname);
        return -1;
    }
    linux_cap_t *live = calloc(1, sizeof(*live));
    if (live == NULL) {
        fprintf(stderr, "[live] out of memory\n");
        return -1;
    }
    live->fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (live->fd < 0) {
        if (errno == EPERM || errno == EACCES) {
            fprintf(stderr, "[live] AF_PACKET socket: %s. Live capture needs root "
                    "or CAP_NET_RAW (sudo, or: sudo setcap cap_net_raw+ep privgw); "
                    "or replay a capture with -r FILE.pcap\n", strerror(errno));
        } else {
            fprintf(stderr, "[live] AF_PACKET socket: %s\n", strerror(errno));
        }
        free(live);
        return -1;
    }

    struct ifreq request;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, ifname, strlen(ifname) + 1);
    if (ioctl(live->fd, SIOCGIFINDEX, &request) != 0) {
        fprintf(stderr, "[live] interface '%s': %s (see `ip link`)\n", ifname, strerror(errno));
        goto failed;
    }
    int ifindex = request.ifr_ifindex;
    if (ioctl(live->fd, SIOCGIFHWADDR, &request) != 0) {
        fprintf(stderr, "[live] SIOCGIFHWADDR '%s': %s\n", ifname, strerror(errno));
        goto failed;
    }
    int hw = request.ifr_hwaddr.sa_family;
    if (hw != ARPHRD_ETHER && hw != ARPHRD_LOOPBACK) {
        fprintf(stderr, "[live] '%s' is not an Ethernet interface (type %d)\n", ifname, hw);
        goto failed;
    }
    live->is_loopback = (hw == ARPHRD_LOOPBACK);
    if (ioctl(live->fd, SIOCGIFFLAGS, &request) == 0 && !(request.ifr_flags & IFF_UP)) {
        fprintf(stderr, "[live] warning: interface '%s' is down\n", ifname);
    }

    struct sockaddr_ll address;
    memset(&address, 0, sizeof(address));
    address.sll_family   = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex  = ifindex;
    if (bind(live->fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        fprintf(stderr, "[live] bind to '%s': %s\n", ifname, strerror(errno));
        goto failed;
    }
    struct timeval timeout = { 0, 100000 };
    if (setsockopt(live->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        fprintf(stderr, "[live] SO_RCVTIMEO: %s\n", strerror(errno));
        goto failed;
    }
    int rcvbuf = 4 * 1024 * 1024;
    if (setsockopt(live->fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0) {
        fprintf(stderr, "[live] warning: SO_RCVBUF: %s\n", strerror(errno));
    }
    if (promisc) {
        struct packet_mreq membership;
        memset(&membership, 0, sizeof(membership));
        membership.mr_ifindex = ifindex;
        membership.mr_type    = PACKET_MR_PROMISC;
        if (setsockopt(live->fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                       &membership, sizeof(membership)) != 0) {
            fprintf(stderr, "[live] promiscuous mode on '%s': %s\n", ifname, strerror(errno));
            goto failed;
        }
    }
    cap->impl = live;
    if (linux_drops(cap) != 0) {              /* reset the kernel counter   */
        live->drops = 0;
    }

    cap->kind         = "live";
    cap->linktype     = 1;                 /* LINKTYPE_ETHERNET               */
    cap->lossless     = 0;
    cap->next         = linux_next;
    cap->kernel_drops = linux_drops;
    cap->close        = linux_close;
    return 0;

failed:
    if (close(live->fd) != 0) {
        fprintf(stderr, "[live] close: %s\n", strerror(errno));
    }
    free(live);
    cap->impl = NULL;
    return -1;
}
#else
typedef int capture_linux_unused_t;     /* not Linux: empty translation unit */
#endif /* __linux__ */

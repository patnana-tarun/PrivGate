/*
 * capture_bpf.c
 * ----------------------------------------------------------------------------
 * Live capture on QNX 8.0 (FR-1): the FreeBSD-style Berkeley Packet Filter
 * that io-sock provides as /dev/bpf (also builds on the BSDs).
 *
 * Set-up order matters (FreeBSD bpf(4) semantics):
 *   open("/dev/bpf")            cloning device: every open is a new instance
 *   BIOCSBLEN  (u_int)          buffer size; only allowed BEFORE BIOCSETIF
 *   BIOCSETIF  (struct ifreq)   attach to the interface
 *   BIOCIMMEDIATE (u_int 1)     return each frame at once, do not wait for a
 *                               full buffer
 *   BIOCSRTIMEOUT (timeval)     read() returns after 100 ms even if idle
 *   BIOCPROMISC                 optional
 *   BIOCSETF   (accept-all)     QNX io-sock delivers nothing to a descriptor
 *                               without a real filter (see capture_open_live)
 *   BIOCGDLT                    must be DLT_EN10MB (Ethernet)
 *   BIOCGBLEN  (u_int)          the size the kernel really uses; every read()
 *                               must ask for exactly this many bytes
 * One read() returns several records:
 *   [struct bpf_hdr][frame bytes][pad to BPF_WORDALIGN] ...
 *   bh_hdrlen = header length (data starts there), bh_caplen = bytes stored,
 *   bh_datalen = length on the wire.
 * Drops: BIOCGSTATS -> struct bpf_stat.bs_drop (cumulative, 32-bit).
 * After all records of a read are copied into ring slots, the read buffer
 * is zeroed so no raw frame stays behind (FR-16).
 * Needs root (or read access to /dev/bpf).
 * ----------------------------------------------------------------------------
 */
#if defined(__QNX__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__APPLE__)
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/bpf.h>
#include "capture.h"

#define BPF_WANT_BUFFER  (512u * 1024u)   /* clamped by net.bpf.maxbufsize   */

typedef struct {
    int      fd;
    uint8_t *buf;
    uint32_t blen;                /* from BIOCGBLEN                          */
    uint32_t have;                /* bytes returned by the last read()       */
    uint32_t off;                 /* next record inside buf                  */
    uint32_t last_drop;           /* last bs_drop seen (for 32-bit wrap)     */
    uint64_t drops;
} bpf_cap_t;

/* Zero what the last read() returned and forget it. */
static void bpf_wipe(bpf_cap_t *bpf)
{
    if (bpf->have > 0) {
        memset(bpf->buf, 0, bpf->have);
    }
    bpf->have = 0;
    bpf->off  = 0;
}

static int bpf_next(capture_t *cap, uint8_t *out, uint32_t size, cap_frame_t *frame)
{
    bpf_cap_t *bpf = cap->impl;

    if (bpf->off >= bpf->have) {
        bpf_wipe(bpf);
        ssize_t got = read(bpf->fd, bpf->buf, bpf->blen);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                return CAP_TIMEOUT;
            }
            fprintf(stderr, "[bpf] read: %s\n", strerror(errno));
            return CAP_ERROR;
        }
        if (got == 0) {
            return CAP_TIMEOUT;                  /* BIOCSRTIMEOUT expired    */
        }
        bpf->have = (uint32_t)got;
        bpf->off  = 0;
    }

    /* The header on the wire ends at bh_hdrlen: sizeof(struct bpf_hdr) also
     * counts the struct's tail padding (26 vs 32 bytes on aarch64), and the
     * kernel's bh_hdrlen (here 26) may be smaller than the sizeof. This is
     * FreeBSD's SIZEOF_BPF_HDR; checking against sizeof rejected every
     * record on QNX io-sock. */
    const uint32_t min_hdr = (uint32_t)(offsetof(struct bpf_hdr, bh_hdrlen) +
                                        sizeof(((struct bpf_hdr *)0)->bh_hdrlen));
    struct bpf_hdr header;
    memset(&header, 0, sizeof(header));
    if (bpf->off + min_hdr > bpf->have) {
        bpf_wipe(bpf);                           /* malformed tail           */
        return CAP_TIMEOUT;
    }
    memcpy(&header, bpf->buf + bpf->off, min_hdr);
    uint32_t hdrlen = header.bh_hdrlen;
    uint32_t caplen = header.bh_caplen;
    if (hdrlen < min_hdr ||
        (uint64_t)bpf->off + hdrlen + caplen > bpf->have) {
        fprintf(stderr, "[bpf] malformed record (hdrlen %u caplen %u), "
                "rest of buffer skipped\n", hdrlen, caplen);
        bpf_wipe(bpf);
        return CAP_TIMEOUT;
    }
    uint32_t copy = caplen < size ? caplen : size;
    memcpy(out, bpf->buf + bpf->off + hdrlen, copy);
    frame->caplen  = copy;
    frame->wirelen = header.bh_datalen > caplen ? header.bh_datalen : caplen;
    frame->ts_sec  = (uint32_t)header.bh_tstamp.tv_sec;
    frame->ts_usec = (uint32_t)header.bh_tstamp.tv_usec;

    bpf->off += BPF_WORDALIGN(hdrlen + caplen);
    if (bpf->off >= bpf->have) {
        bpf_wipe(bpf);                           /* all records consumed     */
    }
    return CAP_FRAME;
}

static uint64_t bpf_drops(capture_t *cap)
{
    bpf_cap_t *bpf = cap->impl;
    struct bpf_stat stats;
    memset(&stats, 0, sizeof(stats));
    if (ioctl(bpf->fd, BIOCGSTATS, &stats) == 0) {
        uint32_t now = (uint32_t)stats.bs_drop;
        bpf->drops += (uint32_t)(now - bpf->last_drop);   /* wrap-safe      */
        bpf->last_drop = now;
    }
    return bpf->drops;
}

static void bpf_close(capture_t *cap)
{
    bpf_cap_t *bpf = cap->impl;
    if (bpf == NULL) {
        return;
    }
    if (bpf->buf != NULL) {
        memset(bpf->buf, 0, bpf->blen);
        free(bpf->buf);
    }
    if (bpf->fd >= 0 && close(bpf->fd) != 0) {
        fprintf(stderr, "[bpf] close: %s\n", strerror(errno));
    }
    free(bpf);
    cap->impl = NULL;
}

/* Open the cloning /dev/bpf, or the first free /dev/bpfN on older stacks. */
static int bpf_open_device(void)
{
    int fd = open("/dev/bpf", O_RDWR);
    if (fd >= 0 || (errno != ENOENT && errno != EBUSY)) {
        return fd;
    }
    for (int unit = 0; unit < 16; unit++) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/bpf%d", unit);
        fd = open(path, O_RDWR);
        if (fd >= 0 || errno != EBUSY) {
            return fd;
        }
    }
    return -1;
}

int capture_open_live(capture_t *cap, const char *ifname, int promisc)
{
    memset(cap, 0, sizeof(*cap));
    if (strlen(ifname) >= IFNAMSIZ) {
        fprintf(stderr, "[bpf] interface name '%s' too long\n", ifname);
        return -1;
    }
    bpf_cap_t *bpf = calloc(1, sizeof(*bpf));
    if (bpf == NULL) {
        fprintf(stderr, "[bpf] out of memory\n");
        return -1;
    }
    bpf->fd = bpf_open_device();
    if (bpf->fd < 0) {
        int error = errno;
        if (error == EACCES || error == EPERM) {
            fprintf(stderr, "[bpf] open /dev/bpf: %s. Live capture needs root "
                    "(run as root, or replay a capture with -r FILE.pcap)\n",
                    strerror(error));
        } else if (error == ENOENT) {
            fprintf(stderr, "[bpf] open /dev/bpf: %s. Is io-sock running "
                    "(with bpf support)?\n", strerror(error));
        } else {
            fprintf(stderr, "[bpf] open /dev/bpf: %s\n", strerror(error));
        }
        free(bpf);
        return -1;
    }

    u_int blen = BPF_WANT_BUFFER;
    if (ioctl(bpf->fd, BIOCSBLEN, &blen) != 0) {        /* before BIOCSETIF */
        fprintf(stderr, "[bpf] BIOCSBLEN %u: %s (keeping the default size)\n",
                BPF_WANT_BUFFER, strerror(errno));
    }

    struct ifreq request;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, ifname, strlen(ifname) + 1);
    if (ioctl(bpf->fd, BIOCSETIF, &request) != 0) {
        fprintf(stderr, "[bpf] BIOCSETIF '%s': %s (check the name with ifconfig; "
                "Pi 4: genet0, Pi 5: see ifconfig)\n", ifname, strerror(errno));
        goto failed;
    }
    u_int one = 1;
    if (ioctl(bpf->fd, BIOCIMMEDIATE, &one) != 0) {
        fprintf(stderr, "[bpf] BIOCIMMEDIATE: %s\n", strerror(errno));
        goto failed;
    }
    struct timeval timeout;
    timeout.tv_sec  = 0;
    timeout.tv_usec = 100000;                            /* 100 ms           */
    if (ioctl(bpf->fd, BIOCSRTIMEOUT, &timeout) != 0) {
        fprintf(stderr, "[bpf] BIOCSRTIMEOUT: %s\n", strerror(errno));
        goto failed;
    }
    if (promisc && ioctl(bpf->fd, BIOCPROMISC, NULL) != 0) {
        fprintf(stderr, "[bpf] BIOCPROMISC '%s': %s\n", ifname, strerror(errno));
        goto failed;
    }
    /* Accept-all filter: load the packet length, return it (= whole frame).
     * Required on QNX 8.0 io-sock: a descriptor without a filter, or with
     * only a single "ret #k" snaplen filter, is treated as writer-only and
     * never receives a frame (BIOCGSTATS bs_recv stays 0), whatever
     * net.bpf.optimize_writers says. Measured on a Pi 4 (QNX 8.0.0,
     * 2026/06/05): no filter -> 0 frames; this 2-instruction filter -> all.
     * tcpdump works there only because it always calls pcap_setfilter(). */
    static struct bpf_insn accept_all[] = {
        BPF_STMT(BPF_LD + BPF_W + BPF_LEN, 0),
        BPF_STMT(BPF_RET + BPF_A, 0),
    };
    struct bpf_program program;
    program.bf_len   = sizeof(accept_all) / sizeof(accept_all[0]);
    program.bf_insns = accept_all;
    if (ioctl(bpf->fd, BIOCSETF, &program) != 0) {
        fprintf(stderr, "[bpf] BIOCSETF (accept-all): %s\n", strerror(errno));
        goto failed;
    }
    u_int dlt = 0;
    if (ioctl(bpf->fd, BIOCGDLT, &dlt) != 0) {
        fprintf(stderr, "[bpf] BIOCGDLT: %s\n", strerror(errno));
        goto failed;
    }
    if (dlt != DLT_EN10MB) {
        fprintf(stderr, "[bpf] '%s' link type %u is not Ethernet\n", ifname, dlt);
        goto failed;
    }
    u_int actual = 0;
    if (ioctl(bpf->fd, BIOCGBLEN, &actual) != 0 || actual == 0) {
        fprintf(stderr, "[bpf] BIOCGBLEN: %s\n", strerror(errno));
        goto failed;
    }
    bpf->blen = actual;
    bpf->buf  = calloc(1, actual);
    if (bpf->buf == NULL) {
        fprintf(stderr, "[bpf] out of memory (%u-byte buffer)\n", actual);
        goto failed;
    }
    struct bpf_stat stats;
    memset(&stats, 0, sizeof(stats));
    if (ioctl(bpf->fd, BIOCGSTATS, &stats) == 0) {
        bpf->last_drop = (uint32_t)stats.bs_drop;        /* baseline         */
    }

    cap->kind         = "live";
    cap->linktype     = 1;                 /* LINKTYPE_ETHERNET               */
    cap->lossless     = 0;
    cap->next         = bpf_next;
    cap->kernel_drops = bpf_drops;
    cap->close        = bpf_close;
    cap->impl         = bpf;
    return 0;

failed:
    if (close(bpf->fd) != 0) {
        fprintf(stderr, "[bpf] close: %s\n", strerror(errno));
    }
    free(bpf);
    return -1;
}
#else
typedef int capture_bpf_unused_t;        /* not QNX/BSD: empty translation unit */
#endif

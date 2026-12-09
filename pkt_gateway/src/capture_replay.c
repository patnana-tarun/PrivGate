/*
 * capture_replay.c
 * ----------------------------------------------------------------------------
 * Replay backend: reads a classic pcap file (FR-2) and hands its frames to
 * the same pipeline as live capture.
 *
 *   - both byte orders, microsecond and nanosecond timestamps
 *   - Ethernet (1) or CAN (227, LINKTYPE_CAN_SOCKETCAN) link type; pcapng
 *     and "any"-interface captures are refused with a hint, like
 *     pkt_client's pcap_batch.c. The pipeline branches on cap->linktype.
 *   - --speed max : as fast as the pipeline takes them (lossless: the
 *                   capture thread waits while the ring is full)
 *   - --speed real: frames are released at their recorded pace; the wait
 *                   is done in steps of at most 100 ms (returns CAP_TIMEOUT)
 *   - records longer than the slot (9216 bytes) are cut; the frame then
 *     counts as truncated and its payload is wiped downstream
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include "capture.h"
#include "../../common/pg_lat.h"

#define PCAP_MAGIC_USEC        0xA1B2C3D4u
#define PCAP_MAGIC_NSEC        0xA1B23C4Du
#define PCAP_MAGIC_USEC_SWAP   0xD4C3B2A1u
#define PCAP_MAGIC_NSEC_SWAP   0x4D3CB2A1u
#define PCAPNG_MAGIC           0x0A0D0D0Au
#define LINKTYPE_ETHERNET      1u
#define LINKTYPE_CAN_SOCKETCAN 227u
#define LINKTYPE_LINUX_SLL     113u
#define LINKTYPE_LINUX_SLL2    276u
#define PCAP_MAX_RECORD_BYTES  262144u
#define REPLAY_MAX_SLEEP_NS    100000000ull

typedef struct {
    FILE     *file;
    char      path[512];
    int       swap;               /* file byte order differs from ours       */
    int       nsec;               /* timestamps are nanoseconds              */
    int       speed_real;
    int       have_pending;       /* record header read, data not yet        */
    uint32_t  rec[4];             /* ts_sec, ts_frac, caplen, wirelen (host) */
    int       paced;              /* first frame seen (speed real)           */
    uint64_t  first_ts_ns;
    uint64_t  start_ns;
    uint64_t  record_no;
} replay_t;

static uint32_t swap_u32(uint32_t value)
{
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8)  | ((value & 0xFF000000u) >> 24);
}

/* Sleep ns nanoseconds (interrupted sleeps simply return early). */
static void sleep_ns(uint64_t ns)
{
    struct timespec pause = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
    if (nanosleep(&pause, NULL) != 0 && errno != EINTR) {
        fprintf(stderr, "[replay] nanosleep: %s\n", strerror(errno));
    }
}

static int replay_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    replay_t *replay = cap->impl;

    if (!replay->have_pending) {
        uint8_t header[16];
        size_t got = fread(header, 1, sizeof(header), replay->file);
        if (got == 0 && feof(replay->file)) {
            return CAP_EOF;
        }
        if (got != sizeof(header)) {
            fprintf(stderr, "[replay] '%s': record %llu header cut short, "
                    "stopping there\n", replay->path,
                    (unsigned long long)replay->record_no + 1);
            return CAP_EOF;
        }
        memcpy(replay->rec, header, sizeof(header));
        if (replay->swap) {
            for (int index = 0; index < 4; index++) {
                replay->rec[index] = swap_u32(replay->rec[index]);
            }
        }
        if (replay->rec[2] > PCAP_MAX_RECORD_BYTES) {
            fprintf(stderr, "[replay] '%s': record %llu claims %u bytes, file "
                    "is corrupt; stopping there\n", replay->path,
                    (unsigned long long)replay->record_no + 1, replay->rec[2]);
            return CAP_EOF;
        }
        replay->have_pending = 1;
    }

    if (replay->speed_real) {
        uint64_t frac_ns = replay->nsec ? replay->rec[1] : (uint64_t)replay->rec[1] * 1000u;
        uint64_t ts_ns   = (uint64_t)replay->rec[0] * 1000000000ull + frac_ns;
        uint64_t now     = pg_now_ns();
        if (!replay->paced) {
            replay->paced       = 1;
            replay->first_ts_ns = ts_ns;
            replay->start_ns    = now;
        }
        uint64_t due = replay->start_ns +
                       (ts_ns > replay->first_ts_ns ? ts_ns - replay->first_ts_ns : 0);
        if (due > now) {
            uint64_t wait = due - now;
            sleep_ns(wait < REPLAY_MAX_SLEEP_NS ? wait : REPLAY_MAX_SLEEP_NS);
            if (due > pg_now_ns()) {
                return CAP_TIMEOUT;
            }
        }
    }

    uint32_t caplen = replay->rec[2];
    uint32_t copy   = caplen < size ? caplen : size;
    if (copy > 0 && fread(buf, 1, copy, replay->file) != copy) {
        fprintf(stderr, "[replay] '%s': record %llu data cut short, stopping there\n",
                replay->path, (unsigned long long)replay->record_no + 1);
        memset(buf, 0, copy);
        return CAP_EOF;
    }
    if (caplen > copy && fseek(replay->file, (long)(caplen - copy), SEEK_CUR) != 0) {
        fprintf(stderr, "[replay] '%s': fseek: %s\n", replay->path, strerror(errno));
        memset(buf, 0, copy);
        return CAP_EOF;
    }
    replay->have_pending = 0;
    replay->record_no++;
    frame->caplen  = copy;
    frame->wirelen = replay->rec[3] > caplen ? replay->rec[3] : caplen;
    frame->ts_sec  = replay->rec[0];
    frame->ts_usec = replay->nsec ? replay->rec[1] / 1000u : replay->rec[1];
    return CAP_FRAME;
}

static uint64_t replay_drops(capture_t *cap)
{
    (void)cap;
    return 0;
}

static void replay_close(capture_t *cap)
{
    replay_t *replay = cap->impl;
    if (replay == NULL) {
        return;
    }
    if (replay->file != NULL && fclose(replay->file) != 0) {
        fprintf(stderr, "[replay] fclose: %s\n", strerror(errno));
    }
    free(replay);
    cap->impl = NULL;
}

int capture_open_replay(capture_t *cap, const char *path, int speed_real)
{
    memset(cap, 0, sizeof(*cap));
    replay_t *replay = calloc(1, sizeof(*replay));
    if (replay == NULL) {
        fprintf(stderr, "[replay] out of memory\n");
        return -1;
    }
    snprintf(replay->path, sizeof(replay->path), "%s", path);
    replay->speed_real = speed_real;
    replay->file = fopen(path, "rb");
    if (replay->file == NULL) {
        fprintf(stderr, "[replay] cannot open '%s': %s\n", path, strerror(errno));
        free(replay);
        return -1;
    }

    uint32_t header[6];          /* magic, version, zone, sigfigs, snap, link */
    if (fread(header, sizeof(header), 1, replay->file) != 1) {
        fprintf(stderr, "[replay] '%s' is too short to be a pcap file\n", path);
        goto failed;
    }
    switch (header[0]) {
    case PCAP_MAGIC_USEC:                                          break;
    case PCAP_MAGIC_NSEC:      replay->nsec = 1;                   break;
    case PCAP_MAGIC_USEC_SWAP: replay->swap = 1;                   break;
    case PCAP_MAGIC_NSEC_SWAP: replay->swap = 1; replay->nsec = 1; break;
    case PCAPNG_MAGIC:
        fprintf(stderr, "[replay] '%s' is pcapng. Convert it: editcap -F pcap "
                "in.pcapng out.pcap (or Wireshark File > Save As > pcap)\n", path);
        goto failed;
    default:
        fprintf(stderr, "[replay] '%s': unknown magic 0x%08X, not a pcap file\n",
                path, header[0]);
        goto failed;
    }
    uint32_t link = replay->swap ? swap_u32(header[5]) : header[5];
    link &= 0xFFFFu;                             /* upper bits: FCS info    */
    if (link != LINKTYPE_ETHERNET && link != LINKTYPE_CAN_SOCKETCAN) {
        if (link == LINKTYPE_LINUX_SLL || link == LINKTYPE_LINUX_SLL2) {
            fprintf(stderr, "[replay] '%s' was captured on the 'any' interface "
                    "(no Ethernet headers); capture on one interface\n", path);
        } else {
            fprintf(stderr, "[replay] '%s': link type %u is not Ethernet (1) "
                    "or CAN (227)\n", path, link);
        }
        goto failed;
    }

    cap->kind         = "replay";
    cap->linktype     = link;
    cap->lossless     = 1;
    cap->next         = replay_next;
    cap->kernel_drops = replay_drops;
    cap->close        = replay_close;
    cap->impl         = replay;
    return 0;

failed:
    if (fclose(replay->file) != 0) {
        fprintf(stderr, "[replay] fclose: %s\n", strerror(errno));
    }
    free(replay);
    return -1;
}

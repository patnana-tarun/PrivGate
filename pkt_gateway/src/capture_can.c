/*
 * capture_can.c
 * ----------------------------------------------------------------------------
 * Live CAN capture for privgw --can SPEC:
 *
 *   SPEC                 backend               file
 *   mcp2515:0 | :1       MCP2515 on SPI0       capture_mcp2515.c (listen-only)
 *   slcan:/dev/ttyACM0   slcan serial adapter  this file (any OS)
 *   /dev/canN/rxM, canN  QNX CAN driver        capture_qnxcan.c   (QNX)
 *   anything else        SocketCAN interface   capture_socketcan.c (Linux)
 *
 * Every backend delivers LINKTYPE_CAN_SOCKETCAN records (common/pg_can.h):
 * 16 bytes for classic CAN, 72 for CAN FD, host timestamp if the source has
 * none. can_make_record() builds them.
 *
 * slcan (Lawicel ASCII protocol, CANable / USBtin / many USB-CAN sticks):
 *   C\r close, Sn\r bit rate (S6 = 500k), L\r open LISTEN-ONLY, O\r open
 *   frames: tIIILDD..\r  TIIIIIIIILDD..\r  rIIIL\r  RIIIIIIIIL\r
 *   CAN FD (slcan FD firmware): dIIIL.. DIIIIIIIIL.. (b/B = with BRS),
 *   L is the DLC as one hex digit (0..F). '\a' = command refused.
 * On QNX a CDC-ACM adapter appears as /dev/serusb1 (devc-serusb).
 * ----------------------------------------------------------------------------
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <termios.h>
#include <sys/select.h>
#include "capture.h"
#include "../../common/pg_can.h"

static const uint8_t dlc_to_len[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64 };

int can_make_record(uint8_t *buf, uint32_t size, uint32_t id, int ext, int rtr,
                    const uint8_t *data, uint8_t len, int fd, cap_frame_t *frame)
{
    uint32_t reclen = fd ? PG_CAN_FD_MTU : PG_CAN_MTU;
    if (size < reclen || len > (fd ? 64u : 8u)) {
        return -1;
    }
    pg_can_put_header(buf, id, ext, rtr, 0, len, fd ? PG_CANFD_FDF : 0);
    memset(buf + PG_CAN_HDR_LEN, 0, reclen - PG_CAN_HDR_LEN);
    if (!rtr && len > 0 && data != NULL) {
        memcpy(buf + PG_CAN_HDR_LEN, data, len);
    }
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        now.tv_sec = 0;
        now.tv_nsec = 0;
    }
    frame->caplen  = reclen;
    frame->wirelen = reclen;
    frame->ts_sec  = (uint32_t)now.tv_sec;
    frame->ts_usec = (uint32_t)(now.tv_nsec / 1000);
    return 0;
}

/* ================================================================ slcan == */
typedef struct {
    int      fd;
    char     path[256];
    char     line[160];
    size_t   used;
    uint64_t errors;                 /* lines the adapter flagged / garbage */
} slcan_t;

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hexnum(const char *s, int digits, uint32_t *out)
{
    uint32_t value = 0;
    for (int k = 0; k < digits; k++) {
        int d = hexval(s[k]);
        if (d < 0) {
            return -1;
        }
        value = value * 16u + (uint32_t)d;
    }
    *out = value;
    return 0;
}

/* Parse one slcan frame line (without '\r'). Returns 0 or -1. */
int slcan_parse_line(const char *line, size_t n, uint32_t *id, int *ext, int *rtr,
                     int *fd, uint8_t *data, uint8_t *len)
{
    if (n < 1) {
        return -1;
    }
    char kind = line[0];
    *ext = (kind == 'T' || kind == 'R' || kind == 'D' || kind == 'B');
    *rtr = (kind == 'r' || kind == 'R');
    *fd  = (kind == 'd' || kind == 'D' || kind == 'b' || kind == 'B');
    if (!strchr("tTrRdDbB", kind)) {
        return -1;
    }
    int idlen = *ext ? 8 : 3;
    if (n < (size_t)(1 + idlen + 1) || hexnum(line + 1, idlen, id) != 0) {
        return -1;
    }
    if (*id > (*ext ? PG_CAN_EFF_MASK : PG_CAN_SFF_MASK)) {
        return -1;
    }
    uint32_t dlc;
    if (hexnum(line + 1 + idlen, 1, &dlc) != 0 || (!*fd && dlc > 8u)) {
        return -1;
    }
    *len = *fd ? dlc_to_len[dlc] : (uint8_t)dlc;
    size_t pos = (size_t)(1 + idlen + 1);
    if (*rtr) {
        return 0;
    }
    if (n < pos + 2u * *len) {
        return -1;
    }
    for (unsigned k = 0; k < *len; k++) {
        uint32_t byte;
        if (hexnum(line + pos + 2u * k, 2, &byte) != 0) {
            return -1;
        }
        data[k] = (uint8_t)byte;
    }
    return 0;                         /* optional 4-digit timestamp ignored  */
}

static int slcan_send(slcan_t *s, const char *cmd)
{
    size_t n = strlen(cmd);
    if (write(s->fd, cmd, n) != (ssize_t)n) {
        fprintf(stderr, "[slcan] write '%s' to %s: %s\n", cmd, s->path, strerror(errno));
        return -1;
    }
    return 0;
}

static int slcan_next(capture_t *cap, uint8_t *buf, uint32_t size, cap_frame_t *frame)
{
    slcan_t *s = cap->impl;
    for (;;) {
        /* a complete line already buffered? */
        for (size_t k = 0; k < s->used; k++) {
            char c = s->line[k];
            if (c == '\r' || c == '\n' || c == '\a') {
                size_t n = k;
                uint32_t id;
                int ext, rtr, fd, ok = -1;
                uint8_t data[64], len = 0;
                if (c != '\a' && n > 0) {
                    ok = slcan_parse_line(s->line, n, &id, &ext, &rtr, &fd, data, &len);
                }
                if (c == '\a' || (n > 0 && ok != 0 && s->line[0] != 'z' && s->line[0] != 'Z')) {
                    s->errors++;
                }
                memmove(s->line, s->line + k + 1, s->used - k - 1);
                s->used -= k + 1;
                if (ok == 0 && can_make_record(buf, size, id, ext, rtr, data, len, fd, frame) == 0) {
                    return CAP_FRAME;
                }
                k = (size_t)-1;                          /* rescan buffer   */
            }
        }
        if (s->used >= sizeof(s->line) - 1) {
            s->used = 0;                                 /* garbage: drop   */
            s->errors++;
        }
        fd_set set;
        FD_ZERO(&set);
        FD_SET(s->fd, &set);
        struct timeval wait = { 0, 100000 };
        int ready = select(s->fd + 1, &set, NULL, NULL, &wait);
        if (ready < 0) {
            if (errno == EINTR) {
                return CAP_TIMEOUT;
            }
            fprintf(stderr, "[slcan] select: %s\n", strerror(errno));
            return CAP_ERROR;
        }
        if (ready == 0) {
            return CAP_TIMEOUT;
        }
        ssize_t got = read(s->fd, s->line + s->used, sizeof(s->line) - 1 - s->used);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN) {
                return CAP_TIMEOUT;
            }
            fprintf(stderr, "[slcan] read %s: %s\n", s->path, strerror(errno));
            return CAP_ERROR;
        }
        if (got == 0) {
            fprintf(stderr, "[slcan] %s closed (adapter unplugged?)\n", s->path);
            return CAP_ERROR;
        }
        s->used += (size_t)got;
    }
}

static uint64_t slcan_drops(capture_t *cap)
{
    (void)cap;
    return 0;                         /* slcan reports no overflow count     */
}

static void slcan_close(capture_t *cap)
{
    slcan_t *s = cap->impl;
    if (s == NULL) {
        return;
    }
    if (s->fd >= 0) {
        if (slcan_send(s, "C\r") != 0) {
            /* already reported */
        }
        if (close(s->fd) != 0) {
            fprintf(stderr, "[slcan] close: %s\n", strerror(errno));
        }
    }
    free(s);
    cap->impl = NULL;
}

int capture_open_slcan(capture_t *cap, const char *tty, const can_opts_t *opts)
{
    static const uint32_t rates[] = { 10000, 20000, 50000, 100000, 125000,
                                      250000, 500000, 800000, 1000000 };
    int code = -1;
    for (int k = 0; k < 9; k++) {
        if (rates[k] == opts->bitrate) {
            code = k;
        }
    }
    memset(cap, 0, sizeof(*cap));
    if (code < 0) {
        fprintf(stderr, "[slcan] bit rate %u not offered by slcan (10k 20k 50k 100k "
                "125k 250k 500k 800k 1M)\n", opts->bitrate);
        return -1;
    }
    slcan_t *s = calloc(1, sizeof(*s));
    if (s == NULL) {
        fprintf(stderr, "[slcan] out of memory\n");
        return -1;
    }
    snprintf(s->path, sizeof(s->path), "%s", tty);
    s->fd = open(tty, O_RDWR | O_NOCTTY);
    if (s->fd < 0) {
        fprintf(stderr, "[slcan] cannot open %s: %s\n", tty, strerror(errno));
        free(s);
        return -1;
    }
    struct termios tio;
    if (tcgetattr(s->fd, &tio) == 0) {
        cfmakeraw(&tio);
        if (cfsetispeed(&tio, B115200) != 0 || cfsetospeed(&tio, B115200) != 0 ||
            tcsetattr(s->fd, TCSANOW, &tio) != 0) {
            fprintf(stderr, "[slcan] %s: cannot set raw 115200 (USB adapters ignore it)\n", tty);
        }
    }
    cap->impl  = s;
    cap->close = slcan_close;
    char cmd[16];
    snprintf(cmd, sizeof(cmd), "S%d\r", code);
    if (slcan_send(s, "C\r") != 0 || slcan_send(s, cmd) != 0 ||
        slcan_send(s, opts->listen_only ? "L\r" : "O\r") != 0) {
        slcan_close(cap);
        return -1;
    }
    printf("[slcan] %s: %u bit/s, %s\n", tty, opts->bitrate,
           opts->listen_only ? "LISTEN-ONLY (passive)" : "NORMAL (acks frames)");
    cap->kind         = "live";
    cap->linktype     = PG_LINKTYPE_CAN;
    cap->lossless     = 0;
    cap->next         = slcan_next;
    cap->kernel_drops = slcan_drops;
    return 0;
}

/* ============================================================ dispatch == */
int capture_open_can(capture_t *cap, const char *spec, const can_opts_t *opts)
{
    if (strncmp(spec, "mcp2515:", 8) == 0) {
        const char *ch = spec + 8;
        if ((ch[0] != '0' && ch[0] != '1') || ch[1] != '\0') {
            fprintf(stderr, "privgw: --can mcp2515:0 (CE0) or mcp2515:1 (CE1)\n");
            return -1;
        }
        return capture_open_mcp2515(cap, ch[0] - '0', opts);
    }
    if (strncmp(spec, "slcan:", 6) == 0) {
        return capture_open_slcan(cap, spec + 6, opts);
    }
#ifdef __QNX__
    return capture_open_qnxcan(cap, spec, opts);
#else
    return capture_open_socketcan(cap, spec, opts);
#endif
}

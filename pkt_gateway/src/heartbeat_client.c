/*
 * heartbeat_client.c
 * ----------------------------------------------------------------------------
 * PrivGate gateway side of the supervisor heartbeat (FR-13, NFR-4).
 *
 * privgw-sup starts privgw with PRIVGW_SUP=1 in the environment. The gateway
 * calls pg_hb_beat() every 100 ms from its main loop, but ONLY while all of
 * its pipeline threads make progress, so a hung pipeline stops the beats and
 * the supervisor kills and restarts the gateway.
 *
 *   QNX    name_open("privgw_sup") gives a connection to the supervisor's
 *          channel; each beat is one pulse:
 *              MsgSendPulse(coid, -1, PRIVGW_HB_PULSE_CODE, sequence)
 *          A pulse is a tiny, non-blocking kernel message: the gateway never
 *          waits for the supervisor, so a slow supervisor cannot stall it.
 *   other  privgw-sup passes one end of a socket pair (or a pipe) in
 *          PRIVGW_HB_FD; each beat writes one byte, non-blocking, without
 *          SIGPIPE if the supervisor is gone.
 *
 * Not supervised (PRIVGW_SUP unset): pg_hb_init() returns 0 and every other
 * function does nothing, so privgw also runs on its own.
 *
 * API: pkt_gateway/src/gw_api.h   Shared constants: privgw_sup/src/privgw_hb.h
 * ----------------------------------------------------------------------------
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifdef __QNX__
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#endif

#include "gw_api.h"
#include "../../privgw_sup/src/privgw_hb.h"

#define HB_OPEN_RETRIES      20     /* QNX: name_open attempts ...           */
#define HB_OPEN_RETRY_US     50000  /* ... 50 ms apart = 1 s at most         */
#define HB_ERROR_REPORT_MAX  3      /* failed beats reported on stderr       */

typedef enum { HB_NONE = 0, HB_QNX_PULSE, HB_FD } hb_mode_t;

static hb_mode_t hb_mode = HB_NONE;
static int       hb_coid = -1;      /* QNX connection to privgw_sup          */
static int       hb_fd   = -1;      /* non-QNX heartbeat descriptor          */
static int       hb_fd_is_socket = 1;
static unsigned  hb_errors;         /* consecutive failed beats              */

/* 1 if the environment says privgw-sup started us. */
static int hb_supervised(void)
{
    const char *value = getenv(PRIVGW_ENV_SUP);
    return value != NULL && strcmp(value, "1") == 0;
}

#ifdef __QNX__
/* Connect to the supervisor's registered name, retrying briefly because the
 * supervisor registers its name before it spawns us (so normally the first
 * attempt succeeds). Returns the connection id or -1. */
static int hb_connect_qnx(void)
{
    for (int attempt = 0; attempt < HB_OPEN_RETRIES; attempt++) {
        const char *name = getenv(PRIVGW_ENV_SUP_NAME);
        int coid = name_open(name != NULL && *name != '\0' ? name : PRIVGW_SUP_NAME, 0);
        if (coid != -1) {
            return coid;
        }
        if (errno != ENOENT && errno != EAGAIN && errno != EINTR) {
            break;
        }
        usleep(HB_OPEN_RETRY_US);
    }
    return -1;
}
#endif

/* Parse PRIVGW_HB_FD and check that the descriptor is open. Sets it
 * non-blocking and close-on-exec. Returns the fd or -1. */
static int hb_fd_from_env(void)
{
    const char *text = getenv(PRIVGW_ENV_HB_FD);
    if (text == NULL || *text == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 0 || value > 65535) {
        fprintf(stderr, "[heartbeat] invalid %s=\"%s\"\n", PRIVGW_ENV_HB_FD, text);
        return -1;
    }
    int fd = (int)value;
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1) {
        fprintf(stderr, "[heartbeat] fd %d not open: %s\n", fd, strerror(errno));
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        fprintf(stderr, "[heartbeat] O_NONBLOCK on fd %d: %s\n", fd, strerror(errno));
        /* still usable: a full pipe would only block briefly */
    }
    int fd_flags = fcntl(fd, F_GETFD);
    if (fd_flags != -1 && fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) == -1) {
        fprintf(stderr, "[heartbeat] FD_CLOEXEC on fd %d: %s\n", fd, strerror(errno));
    }
    return fd;
}

/* Find the supervisor. 0 = ready (or not supervised), -1 = supervised but
 * the supervisor cannot be reached (the gateway keeps running; the
 * supervisor will then see no beats and restart it). */
int pg_hb_init(void)
{
    pg_hb_close();
    hb_errors = 0;
    if (!hb_supervised()) {
        return 0;
    }
#ifdef __QNX__
    hb_coid = hb_connect_qnx();
    if (hb_coid != -1) {
        hb_mode = HB_QNX_PULSE;
        return 0;
    }
    fprintf(stderr, "[heartbeat] name_open(\"%s\") failed: %s\n",
            getenv(PRIVGW_ENV_SUP_NAME) != NULL ? getenv(PRIVGW_ENV_SUP_NAME)
                                                : PRIVGW_SUP_NAME, strerror(errno));
    /* fall through: a PRIVGW_HB_FD may still be offered */
#endif
    hb_fd = hb_fd_from_env();
    if (hb_fd != -1) {
        hb_mode = HB_FD;
        hb_fd_is_socket = 1;
        return 0;
    }
    fprintf(stderr, "[heartbeat] %s=1 but no way to reach the supervisor\n",
            PRIVGW_ENV_SUP);
    return -1;
}

/* Report a failed beat on stderr (rate-limited: only the first few). */
static void hb_report_error(const char *what, int error_code)
{
    hb_errors++;
    if (hb_errors <= HB_ERROR_REPORT_MAX) {
        fprintf(stderr, "[heartbeat] %s failed: %s\n", what, strerror(error_code));
    }
}

/* Send one beat. Never blocks. */
void pg_hb_beat(uint32_t sequence)
{
    switch (hb_mode) {
    case HB_NONE:
        return;
#ifdef __QNX__
    case HB_QNX_PULSE:
        /* priority -1: the pulse carries this thread's own priority */
        if (MsgSendPulse(hb_coid, -1, PRIVGW_HB_PULSE_CODE, (int)sequence) == -1) {
            hb_report_error("MsgSendPulse", errno);
        } else {
            hb_errors = 0;
        }
        return;
#endif
    case HB_FD: {
        uint8_t byte = (uint8_t)sequence;
        ssize_t written = -1;
        if (hb_fd_is_socket) {
            int send_flags = 0;
#ifdef MSG_NOSIGNAL
            send_flags |= MSG_NOSIGNAL;          /* no SIGPIPE if sup died   */
#endif
#ifdef MSG_DONTWAIT
            send_flags |= MSG_DONTWAIT;
#endif
            written = send(hb_fd, &byte, 1, send_flags);
            if (written == -1 && errno == ENOTSOCK) {
                hb_fd_is_socket = 0;             /* a plain pipe: use write */
            }
        }
        if (!hb_fd_is_socket) {
            written = write(hb_fd, &byte, 1);
        }
        if (written == 1) {
            hb_errors = 0;
        } else if (written == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            /* supervisor is behind; it only needs one byte per period */
        } else {
            hb_report_error("heartbeat write", written == -1 ? errno : EIO);
        }
        return;
    }
    default:
        return;
    }
}

/* Drop the connection / descriptor. Safe to call more than once. */
void pg_hb_close(void)
{
#ifdef __QNX__
    if (hb_coid != -1 && name_close(hb_coid) == -1) {
        fprintf(stderr, "[heartbeat] name_close: %s\n", strerror(errno));
    }
#endif
    hb_coid = -1;
    if (hb_fd != -1 && close(hb_fd) == -1) {
        fprintf(stderr, "[heartbeat] close: %s\n", strerror(errno));
    }
    hb_fd = -1;
    hb_mode = HB_NONE;
}

/* PRIVGW_RESTARTS from the environment, 0 if unset or invalid. */
uint32_t pg_hb_restart_count(void)
{
    const char *text = getenv(PRIVGW_ENV_RESTARTS);
    if (text == NULL || *text == '\0') {
        return 0;
    }
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}

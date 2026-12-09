/*
 * supervisor.c  -  privgw-sup
 * ----------------------------------------------------------------------------
 * PrivGate supervisor (FR-13, NFR-4). Starts the gateway, watches it and
 * restarts it when it
 *   - exits                       reason "exit",   exit_status = exit code
 *   - dies from a signal (kill -9) reason "signal", exit_status = signal no.
 *   - stops sending heartbeats    reason "hang",   exit_status = 9 (we send
 *     (--miss consecutive          SIGKILL; also catches kill -STOP)
 *     --hb-ms periods without a beat, or no first beat within --grace-ms)
 *
 *   privgw-sup [--hb-ms 100] [--miss 3] [--backoff-ms 200] [--max-restarts 0]
 *              [--log FILE.csv] [--prio 30] [--grace-ms 5000]
 *              [--pidfile FILE] [--term-ms 3000] [--exit-on-success] [-q]
 *              -- /path/to/privgw ARGS...
 *
 * Every restart is one CSV row, in --log and on stdout:
 *   time_iso,restart_no,reason,exit_status,downtime_ms
 * time_iso = when the failure was detected (UTC), downtime_ms = from that
 * detection to the FIRST heartbeat of the restarted gateway (-1 if the new
 * gateway never beat, e.g. it failed again first or the supervisor stopped).
 *
 * The child is started with posix_spawnp() and gets PRIVGW_SUP=1 and
 * PRIVGW_RESTARTS=<n> (shown as "restarts" in /dev/privgw/stats).
 *
 *   QNX    name_attach(NULL, "privgw_sup", 0) registers /dev/name/local/
 *          privgw_sup; the gateway name_open()s it and sends heartbeat
 *          pulses. One MsgReceive() loop on that channel handles:
 *            heartbeat pulse     (PRIVGW_HB_PULSE_CODE, value = sequence)
 *            timer pulse         (timer_create + SIGEV_PULSE, every --hb-ms)
 *            _IO_CONNECT message (sent by name_open)    -> MsgReply EOK
 *            _PULSE_CODE_DISCONNECT (gateway closed/died) -> ConnectDetach
 *          SIGCHLD interrupts MsgReceive (EINTR) so a death is seen at once;
 *          waitpid(WNOHANG) runs on every wake-up.
 *   other  a socket pair; the child writes one byte per beat to fd
 *          PRIVGW_HB_FD; the supervisor poll()s it with a timeout.
 *
 * The supervisor runs at SCHED_RR priority 30 (above every gateway thread,
 * NFR-6: <= 63 needs no privilege on QNX) and restores the original
 * scheduling for the child. SIGTERM/SIGINT: SIGTERM is forwarded to the
 * child, which gets --term-ms to exit (then SIGKILL); the supervisor exits 0.
 *
 * Exit status: 0 stopped by signal (or child exited 0 with
 * --exit-on-success), 1 gave up (--max-restarts reached or first spawn
 * failed), 2 usage error.
 * ----------------------------------------------------------------------------
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#ifdef __QNX__
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#endif

#include "privgw_hb.h"

extern char **environ;

#define SUP_TAG            "[privgw-sup]"
#define BACKOFF_MAX_MS     5000
#define CSV_HEADER         "time_iso,restart_no,reason,exit_status,downtime_ms"

/* ------------------------------------------------------------ options -- */
typedef struct {
    int         hb_ms;
    int         miss;
    int         backoff_ms;
    long        max_restarts;      /* 0 = unlimited                        */
    int         prio;
    int         grace_ms;          /* time allowed for the first beat      */
    int         term_ms;           /* SIGTERM -> SIGKILL on shutdown       */
    int         exit_on_success;
    int         quiet;
    const char *log_path;
    const char *pidfile;
    char      **child_argv;
} sup_opts_t;

/* ------------------------------------------------------------- state -- */
typedef struct {
    pid_t       pid;               /* -1: no child running                 */
    uint64_t    spawn_ms;
    unsigned    beats;             /* since this child was spawned         */
    int         beat_in_tick;
    int         missed;            /* consecutive periods without a beat   */
    int         killing;           /* we sent SIGKILL because of a hang    */
    uint64_t    kill_detect_ms;
    uint32_t    restarts;          /* restarts performed so far            */
    uint64_t    respawn_at;        /* 0 = nothing scheduled                */
    int         backoff_cur;
    int         spawned_once;
    int         done;              /* leave the main loop                  */
    int         exit_code;
    /* the last restart, logged once its child sends its first beat */
    int         pending;
    char        pend_time[48];
    uint32_t    pend_no;
    const char *pend_reason;
    int         pend_status;
    uint64_t    pend_detect_ms;
    FILE       *log;
    /* scheduling to give back to the child */
    int         restore_sched;
    int         orig_policy;
    struct sched_param orig_param;
#ifdef __QNX__
    name_attach_t *attach;
    int         timer_coid;
    timer_t     timer;
    int         timer_ok;
#else
    int         hb_fd;             /* our end of the heartbeat socket pair */
#endif
} sup_t;

static volatile sig_atomic_t stop_requested;
static const char *sup_name = PRIVGW_SUP_NAME;   /* --name                 */

/* --------------------------------------------------------- utilities -- */
static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR && !stop_requested) {
    }
}

/* Wall-clock time as 2026-12-08T10:15:00.123Z. */
static void iso_time(char *buf, size_t size)
{
    struct timespec ts;
    struct tm tm_utc;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || gmtime_r(&ts.tv_sec, &tm_utc) == NULL) {
        snprintf(buf, size, "unknown");
        return;
    }
    char base[32];
    if (strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &tm_utc) == 0) {
        snprintf(buf, size, "unknown");
        return;
    }
    int millis = (int)((ts.tv_nsec / 1000000L) % 1000);
    snprintf(buf, size, "%.24s.%03dZ", base, millis);
}

static void on_stop_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static void on_child_signal(int signo)
{
    (void)signo;              /* only interrupts MsgReceive/poll (EINTR)   */
}

/* Parse a non-negative integer option value; exits with usage error. */
static long parse_number(const char *option, const char *text, long min, long max)
{
    char *end = NULL;
    errno = 0;
    long value = (text != NULL) ? strtol(text, &end, 10) : 0;
    if (text == NULL || errno != 0 || end == text || *end != '\0' ||
        value < min || value > max) {
        fprintf(stderr, SUP_TAG " %s needs a number in %ld..%ld\n", option, min, max);
        exit(2);
    }
    return value;
}

static void usage(const char *program)
{
    fprintf(stderr,
        "usage: %s [--hb-ms 100] [--miss 3] [--backoff-ms 200] [--max-restarts 0]\n"
        "          [--log FILE.csv] [--prio 30] [--grace-ms 5000] [--pidfile FILE]\n"
        "          [--term-ms 3000] [--exit-on-success] [--name privgw_sup] [-q]\n"
        "          -- PROGRAM ARGS...\n",
        program);
}

static void parse_options(int argc, char **argv, sup_opts_t *opts)
{
    opts->hb_ms = PRIVGW_HB_DEFAULT_MS;
    opts->miss = 3;
    opts->backoff_ms = 200;
    opts->max_restarts = 0;
    opts->prio = 30;
    opts->grace_ms = 5000;
    opts->term_ms = 3000;
    opts->exit_on_success = 0;
    opts->quiet = 0;
    opts->log_path = NULL;
    opts->pidfile = NULL;
    opts->child_argv = NULL;

    int index = 1;
    for (; index < argc; index++) {
        const char *arg = argv[index];
        const char *value = (index + 1 < argc) ? argv[index + 1] : NULL;
        if (strcmp(arg, "--") == 0) {
            index++;
            break;
        } else if (strcmp(arg, "--hb-ms") == 0) {
            opts->hb_ms = (int)parse_number(arg, value, 10, 10000); index++;
        } else if (strcmp(arg, "--miss") == 0) {
            opts->miss = (int)parse_number(arg, value, 1, 1000); index++;
        } else if (strcmp(arg, "--backoff-ms") == 0) {
            opts->backoff_ms = (int)parse_number(arg, value, 0, 60000); index++;
        } else if (strcmp(arg, "--max-restarts") == 0) {
            opts->max_restarts = parse_number(arg, value, 0, 1000000000L); index++;
        } else if (strcmp(arg, "--prio") == 0) {
            opts->prio = (int)parse_number(arg, value, 1, 63); index++;
        } else if (strcmp(arg, "--grace-ms") == 0) {
            opts->grace_ms = (int)parse_number(arg, value, 10, 600000); index++;
        } else if (strcmp(arg, "--term-ms") == 0) {
            opts->term_ms = (int)parse_number(arg, value, 0, 600000); index++;
        } else if (strcmp(arg, "--log") == 0 && value != NULL) {
            opts->log_path = value; index++;
        } else if (strcmp(arg, "--pidfile") == 0 && value != NULL) {
            opts->pidfile = value; index++;
        } else if (strcmp(arg, "--name") == 0 && value != NULL) {
            sup_name = value; index++;      /* second gateway (e.g. CAN)   */
        } else if (strcmp(arg, "--exit-on-success") == 0) {
            opts->exit_on_success = 1;
        } else if (strcmp(arg, "-q") == 0) {
            opts->quiet = 1;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(argv[0]);
            exit(0);
        } else if (arg[0] == '-') {
            fprintf(stderr, SUP_TAG " unknown option %s\n", arg);
            usage(argv[0]);
            exit(2);
        } else {
            break;                          /* program without "--"        */
        }
    }
    if (index >= argc) {
        usage(argv[0]);
        exit(2);
    }
    opts->child_argv = &argv[index];
}

/* --------------------------------------------------------- CSV log ---- */
static void log_open(sup_t *s, const sup_opts_t *opts)
{
    s->log = NULL;
    if (opts->log_path == NULL) {
        return;
    }
    s->log = fopen(opts->log_path, "a");
    if (s->log == NULL) {
        fprintf(stderr, SUP_TAG " cannot open log %s: %s (stdout only)\n",
                opts->log_path, strerror(errno));
        return;
    }
    if (fseek(s->log, 0, SEEK_END) == 0 && ftell(s->log) == 0) {
        if (fprintf(s->log, CSV_HEADER "\n") < 0 || fflush(s->log) != 0) {
            fprintf(stderr, SUP_TAG " log write failed: %s\n", strerror(errno));
        }
    }
}

/* Write the pending restart row with the given downtime (-1 = unknown). */
static void log_pending(sup_t *s, long downtime_ms)
{
    if (!s->pending) {
        return;
    }
    char row[160];
    snprintf(row, sizeof(row), "%s,%u,%s,%d,%ld", s->pend_time, s->pend_no,
             s->pend_reason, s->pend_status, downtime_ms);
    printf(SUP_TAG " restart: %s\n", row);
    fflush(stdout);
    if (s->log != NULL) {
        if (fprintf(s->log, "%s\n", row) < 0 || fflush(s->log) != 0) {
            fprintf(stderr, SUP_TAG " log write failed: %s\n", strerror(errno));
        }
    }
    s->pending = 0;
}

/* --------------------------------------------------------- pid file --- */
static void pidfile_write(const sup_opts_t *opts, pid_t pid)
{
    if (opts->pidfile == NULL) {
        return;
    }
    char temp[1024];
    if (snprintf(temp, sizeof(temp), "%s.tmp", opts->pidfile) >= (int)sizeof(temp)) {
        return;
    }
    FILE *file = fopen(temp, "w");
    if (file == NULL) {
        fprintf(stderr, SUP_TAG " pidfile %s: %s\n", temp, strerror(errno));
        return;
    }
    int ok = fprintf(file, "%ld\n", (long)pid) > 0;
    ok = (fclose(file) == 0) && ok;
    if (!ok || rename(temp, opts->pidfile) != 0) {
        fprintf(stderr, SUP_TAG " pidfile %s: %s\n", opts->pidfile, strerror(errno));
    }
}

/* ------------------------------------------------------- scheduling --- */
/* Raise ourselves to SCHED_RR prio; remember the old setting for the child. */
static void raise_priority(sup_t *s, int prio)
{
    s->restore_sched = 0;
    int rc = pthread_getschedparam(pthread_self(), &s->orig_policy, &s->orig_param);
    if (rc != 0) {
        fprintf(stderr, SUP_TAG " pthread_getschedparam: %s\n", strerror(rc));
        return;
    }
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = prio;
    rc = pthread_setschedparam(pthread_self(), SCHED_RR, &param);
    if (rc != 0) {
        fprintf(stderr, SUP_TAG " warning: SCHED_RR priority %d refused (%s); "
                "running with normal scheduling\n", prio, strerror(rc));
        return;
    }
    s->restore_sched = 1;
}

/* ------------------------------------------------ platform: QNX ------- */
#ifdef __QNX__
typedef union {
    uint16_t           type;
    struct _pulse      pulse;
    struct _io_connect connect;
    char               raw[512];
} sup_msg_t;

static void on_beat(sup_t *s, const sup_opts_t *opts);

/* Register the name and start the periodic timer pulse. */
static int platform_init(sup_t *s, const sup_opts_t *opts)
{
    s->attach = name_attach(NULL, sup_name, 0);
    if (s->attach == NULL) {
        int error_code = errno;
        fprintf(stderr, SUP_TAG " name_attach(\"%s\"): %s%s\n", sup_name,
                strerror(error_code),
                error_code == EEXIST ? " (another privgw-sup is running)" :
                (error_code == EPERM || error_code == EACCES) ? " (run as root)" : "");
        return -1;
    }
    /* Side-channel connection to our own channel for the timer's pulses. */
    s->timer_coid = ConnectAttach(0, 0, s->attach->chid, _NTO_SIDE_CHANNEL, 0);
    if (s->timer_coid == -1) {
        fprintf(stderr, SUP_TAG " ConnectAttach: %s\n", strerror(errno));
        return -1;
    }
    struct sigevent event;
    SIGEV_PULSE_INIT(&event, s->timer_coid, opts->prio, PRIVGW_TICK_PULSE_CODE, 0);
    if (timer_create(CLOCK_MONOTONIC, &event, &s->timer) == -1) {
        fprintf(stderr, SUP_TAG " timer_create: %s\n", strerror(errno));
        return -1;
    }
    s->timer_ok = 1;
    struct itimerspec period;
    memset(&period, 0, sizeof(period));
    period.it_value.tv_sec     = opts->hb_ms / 1000;
    period.it_value.tv_nsec    = (long)(opts->hb_ms % 1000) * 1000000L;
    period.it_interval         = period.it_value;
    if (timer_settime(s->timer, 0, &period, NULL) == -1) {
        fprintf(stderr, SUP_TAG " timer_settime: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

/* Handle one pulse from our channel. */
static void handle_pulse(sup_t *s, const sup_opts_t *opts, const struct _pulse *pulse)
{
    switch (pulse->code) {
    case PRIVGW_HB_PULSE_CODE:
        on_beat(s, opts);
        break;
    case PRIVGW_TICK_PULSE_CODE:
        break;                       /* the main loop checks the clock     */
    case _PULSE_CODE_DISCONNECT:
        /* a gateway closed its connection (or died): free our side */
        if (ConnectDetach(pulse->scoid) == -1) {
            fprintf(stderr, SUP_TAG " ConnectDetach: %s\n", strerror(errno));
        }
        break;
    case _PULSE_CODE_UNBLOCK:
    default:
        break;                       /* we never hold a client blocked     */
    }
}

/* Wait for one message or pulse (the timer wakes us every hb_ms, SIGCHLD
 * and SIGTERM interrupt us). timeout_ms is not needed here. */
static void platform_wait(sup_t *s, const sup_opts_t *opts, int timeout_ms)
{
    (void)timeout_ms;
    sup_msg_t msg;
    struct _msg_info info;
    rcvid_t rcvid = MsgReceive(s->attach->chid, &msg, sizeof(msg), &info);
    if (rcvid == -1) {
        if (errno != EINTR) {
            fprintf(stderr, SUP_TAG " MsgReceive: %s\n", strerror(errno));
            sleep_ms(10);
        }
        return;
    }
    if (rcvid == 0) {
        handle_pulse(s, opts, &msg.pulse);
        return;
    }
    if (msg.type == _IO_CONNECT) {
        /* name_open() from the gateway: accept the connection */
        if (MsgReply(rcvid, EOK, NULL, 0) == -1) {
            fprintf(stderr, SUP_TAG " MsgReply: %s\n", strerror(errno));
        }
        return;
    }
    if (MsgError(rcvid, ENOSYS) == -1) {
        fprintf(stderr, SUP_TAG " MsgError: %s\n", strerror(errno));
    }
}

/* Before a respawn: consume pulses still queued from the dead child so
 * none of them is mistaken for the new child's first beat. */
static void platform_before_spawn(sup_t *s, const sup_opts_t *opts)
{
    for (int count = 0; count < 1000; count++) {
        struct _pulse pulse;
        /* NULL ntime = documented immediate timeout: the next receive returns
         * ETIMEDOUT instead of blocking (QNX 8.0 TimerTimeout()). */
        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, NULL, NULL) == -1) {
            return;
        }
        if (MsgReceivePulse(s->attach->chid, &pulse, sizeof(pulse), NULL) == -1) {
            return;                  /* ETIMEDOUT: queue empty             */
        }
        handle_pulse(s, opts, &pulse);   /* pid == -1: beats are ignored  */
    }
}

static int platform_child_env(sup_t *s, char *buf, size_t size)
{
    (void)s; (void)buf; (void)size;
    return 0;                        /* QNX: no fd, the child name_open()s */
}

static void platform_after_spawn(sup_t *s, int ok)
{
    (void)s; (void)ok;
}

static void platform_child_gone(sup_t *s)
{
    (void)s;
}

static void platform_close(sup_t *s)
{
    if (s->timer_ok && timer_delete(s->timer) == -1) {
        fprintf(stderr, SUP_TAG " timer_delete: %s\n", strerror(errno));
    }
    if (s->timer_coid != -1 && ConnectDetach(s->timer_coid) == -1) {
        fprintf(stderr, SUP_TAG " ConnectDetach: %s\n", strerror(errno));
    }
    if (s->attach != NULL && name_detach(s->attach, 0) == -1) {
        fprintf(stderr, SUP_TAG " name_detach: %s\n", strerror(errno));
    }
}

/* ---------------------------------------------- platform: Linux/other -- */
#else
static void on_beat(sup_t *s, const sup_opts_t *opts);
static int child_fd = -1;            /* the child's end until it is spawned */

static int platform_init(sup_t *s, const sup_opts_t *opts)
{
    (void)opts;
    s->hb_fd = -1;
    return 0;
}

/* poll() the heartbeat socket; any number of bytes = "a beat arrived". */
static void platform_wait(sup_t *s, const sup_opts_t *opts, int timeout_ms)
{
    struct pollfd pfd = { .fd = s->hb_fd, .events = POLLIN, .revents = 0 };
    int ready = poll(&pfd, 1, timeout_ms);       /* fd -1 is ignored       */
    if (ready <= 0) {
        if (ready == -1 && errno != EINTR) {
            fprintf(stderr, SUP_TAG " poll: %s\n", strerror(errno));
            sleep_ms(10);
        }
        return;
    }
    if (s->hb_fd == -1) {
        return;
    }
    int got_beat = 0;
    for (;;) {
        uint8_t bytes[256];
        ssize_t count = read(s->hb_fd, bytes, sizeof(bytes));
        if (count > 0) {
            got_beat = 1;
            continue;
        }
        if (count == 0) {                        /* child closed its end   */
            if (close(s->hb_fd) == -1) {
                fprintf(stderr, SUP_TAG " close: %s\n", strerror(errno));
            }
            s->hb_fd = -1;
        } else if (errno == EINTR) {
            continue;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
            fprintf(stderr, SUP_TAG " heartbeat read: %s\n", strerror(errno));
        }
        break;
    }
    if (got_beat) {
        on_beat(s, opts);
    }
}

static void platform_before_spawn(sup_t *s, const sup_opts_t *opts)
{
    (void)s; (void)opts;
}

/* A fresh socket pair per child, so a dead child's unread bytes can never
 * count as the new child's beats. Writes "PRIVGW_HB_FD=<fd>" into buf. */
static int platform_child_env(sup_t *s, char *buf, size_t size)
{
    if (s->hb_fd != -1) {
        (void)close(s->hb_fd);
        s->hb_fd = -1;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == -1) {
        fprintf(stderr, SUP_TAG " socketpair: %s\n", strerror(errno));
        return -1;
    }
    int flags = fcntl(pair[0], F_GETFL);
    if (flags == -1 || fcntl(pair[0], F_SETFL, flags | O_NONBLOCK) == -1 ||
        fcntl(pair[0], F_SETFD, FD_CLOEXEC) == -1) {
        fprintf(stderr, SUP_TAG " fcntl: %s\n", strerror(errno));
        (void)close(pair[0]);
        (void)close(pair[1]);
        return -1;
    }
    s->hb_fd = pair[0];
    child_fd = pair[1];                          /* inherited by the child */
    snprintf(buf, size, PRIVGW_ENV_HB_FD "=%d", child_fd);
    return 1;
}

static void platform_after_spawn(sup_t *s, int ok)
{
    if (child_fd != -1 && close(child_fd) == -1) {
        fprintf(stderr, SUP_TAG " close: %s\n", strerror(errno));
    }
    child_fd = -1;
    if (!ok && s->hb_fd != -1) {
        (void)close(s->hb_fd);
        s->hb_fd = -1;
    }
}

static void platform_child_gone(sup_t *s)
{
    if (s->hb_fd != -1 && close(s->hb_fd) == -1) {
        fprintf(stderr, SUP_TAG " close: %s\n", strerror(errno));
    }
    s->hb_fd = -1;
}

static void platform_close(sup_t *s)
{
    platform_child_gone(s);
}
#endif

/* ---------------------------------------------------------- the logic -- */
/* A heartbeat from the current child. */
static void on_beat(sup_t *s, const sup_opts_t *opts)
{
    if (s->pid == -1 || s->killing) {
        return;                       /* stale beat from a dead child       */
    }
    uint64_t now = now_ms();
    s->beats++;
    s->beat_in_tick = 1;
    if (s->beats == 1) {
        if (!opts->quiet) {
            fprintf(stderr, SUP_TAG " child %ld healthy: first heartbeat %lu ms "
                    "after start\n", (long)s->pid, (unsigned long)(now - s->spawn_ms));
        }
        if (s->pending) {
            log_pending(s, (long)(now - s->pend_detect_ms));
        }
        s->backoff_cur = opts->backoff_ms;
    }
}

/* Build the child's environment: ours without PRIVGW_* + the new values. */
static char **child_environment(const sup_t *s, char *restarts_buf, size_t rsize,
                                const char *fd_entry)
{
    size_t count = 0;
    while (environ != NULL && environ[count] != NULL) {
        count++;
    }
    char **env = calloc(count + 4, sizeof(char *));
    if (env == NULL) {
        return NULL;
    }
    size_t out = 0;
    for (size_t index = 0; index < count; index++) {
        const char *entry = environ[index];
        if (strncmp(entry, PRIVGW_ENV_SUP "=", sizeof(PRIVGW_ENV_SUP)) == 0 ||
            strncmp(entry, PRIVGW_ENV_RESTARTS "=", sizeof(PRIVGW_ENV_RESTARTS)) == 0 ||
            strncmp(entry, PRIVGW_ENV_HB_FD "=", sizeof(PRIVGW_ENV_HB_FD)) == 0) {
            continue;
        }
        env[out++] = (char *)entry;
    }
    static char sup_entry[] = PRIVGW_ENV_SUP "=1";
    snprintf(restarts_buf, rsize, PRIVGW_ENV_RESTARTS "=%u", s->restarts);
    env[out++] = sup_entry;
    env[out++] = restarts_buf;
    if (fd_entry != NULL && fd_entry[0] != '\0') {
        env[out++] = (char *)fd_entry;
    }
    env[out] = NULL;
    return env;
}

/* Start the child. Returns 0 or the posix_spawn error. */
static int spawn_child(sup_t *s, const sup_opts_t *opts)
{
    platform_before_spawn(s, opts);

    char fd_entry[64] = "";
    if (platform_child_env(s, fd_entry, sizeof(fd_entry)) < 0) {
        return EMFILE;
    }
    char restarts_entry[64];
    char **env = child_environment(s, restarts_entry, sizeof(restarts_entry), fd_entry);
    if (env == NULL) {
        platform_after_spawn(s, 0);
        return ENOMEM;
    }

    posix_spawnattr_t attr;
    int rc = posix_spawnattr_init(&attr);
    if (rc != 0) {
        free(env);
        platform_after_spawn(s, 0);
        return rc;
    }
    /* Child starts with an empty signal mask and default handlers for the
     * signals we catch, and with the scheduling we had before raising it. */
    short flags = POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF;
    sigset_t mask, defaults;
    sigemptyset(&mask);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGINT);
    sigaddset(&defaults, SIGCHLD);
    sigaddset(&defaults, SIGPIPE);
    if ((rc = posix_spawnattr_setsigmask(&attr, &mask)) == 0) {
        rc = posix_spawnattr_setsigdefault(&attr, &defaults);
    }
    if (rc == 0 && s->restore_sched) {
        flags |= POSIX_SPAWN_SETSCHEDULER;
        if ((rc = posix_spawnattr_setschedpolicy(&attr, s->orig_policy)) == 0) {
            rc = posix_spawnattr_setschedparam(&attr, &s->orig_param);
        }
    }
    if (rc == 0) {
        rc = posix_spawnattr_setflags(&attr, flags);
    }
    pid_t pid = -1;
    if (rc == 0) {
        rc = posix_spawnp(&pid, opts->child_argv[0], NULL, &attr,
                          opts->child_argv, env);
    }
    (void)posix_spawnattr_destroy(&attr);
    free(env);
    platform_after_spawn(s, rc == 0);
    if (rc != 0) {
        return rc;
    }
    s->pid = pid;
    s->spawn_ms = now_ms();
    s->beats = 0;
    s->beat_in_tick = 0;
    s->missed = 0;
    s->killing = 0;
    s->respawn_at = 0;
    s->spawned_once = 1;
    pidfile_write(opts, pid);
    if (!opts->quiet) {
        fprintf(stderr, SUP_TAG " started %s pid %ld (restarts=%u)\n",
                opts->child_argv[0], (long)pid, s->restarts);
    }
    return 0;
}

/* The child is gone (detected at detect_ms): log and schedule a restart. */
static void child_died(sup_t *s, const sup_opts_t *opts, const char *reason,
                       int status, uint64_t detect_ms)
{
    unsigned beats = s->beats;
    if (!opts->quiet) {
        fprintf(stderr, SUP_TAG " child %ld gone: %s %d after %u beats\n",
                (long)s->pid, reason, status, beats);
    }
    s->pid = -1;
    s->killing = 0;
    platform_child_gone(s);
    if (stop_requested) {
        return;
    }
    if (opts->exit_on_success && strcmp(reason, "exit") == 0 && status == 0) {
        s->done = 1;
        s->exit_code = 0;
        return;
    }
    log_pending(s, -1);              /* previous restart never got healthy */
    if (opts->max_restarts > 0 && (long)s->restarts >= opts->max_restarts) {
        fprintf(stderr, SUP_TAG " giving up after %u restarts (%s %d)\n",
                s->restarts, reason, status);
        s->done = 1;
        s->exit_code = 1;
        return;
    }
    s->restarts++;
    s->pending = 1;
    iso_time(s->pend_time, sizeof(s->pend_time));
    s->pend_no = s->restarts;
    s->pend_reason = reason;
    s->pend_status = status;
    s->pend_detect_ms = detect_ms;

    int delay = s->backoff_cur;
    if (beats == 0) {                /* died before it ever beat: back off */
        int doubled = (s->backoff_cur > 0) ? s->backoff_cur * 2 : 50;
        s->backoff_cur = (doubled > BACKOFF_MAX_MS) ? BACKOFF_MAX_MS : doubled;
    }
    s->respawn_at = now_ms() + (uint64_t)delay;
    if (s->respawn_at == 0) {
        s->respawn_at = 1;
    }
}

/* waitpid(WNOHANG): has the child exited? */
static void reap_child(sup_t *s, const sup_opts_t *opts)
{
    if (s->pid == -1) {
        return;
    }
    int status = 0;
    pid_t result;
    do {
        result = waitpid(s->pid, &status, WNOHANG);
    } while (result == -1 && errno == EINTR);
    if (result == 0) {
        return;
    }
    uint64_t now = now_ms();
    if (result == -1) {
        fprintf(stderr, SUP_TAG " waitpid: %s\n", strerror(errno));
        child_died(s, opts, "exit", -1, now);
        return;
    }
    if (s->killing) {
        child_died(s, opts, "hang", WIFSIGNALED(status) ? WTERMSIG(status) : SIGKILL,
                   s->kill_detect_ms);
    } else if (WIFSIGNALED(status)) {
        child_died(s, opts, "signal", WTERMSIG(status), now);
    } else {
        child_died(s, opts, "exit", WIFEXITED(status) ? WEXITSTATUS(status) : -1, now);
    }
}

/* Once per --hb-ms: count missed beats, kill a hung child. */
static void tick(sup_t *s, const sup_opts_t *opts, uint64_t now)
{
    if (s->pid == -1 || s->killing) {
        return;
    }
    int hung = 0;
    if (s->beats == 0) {
        hung = (now - s->spawn_ms) >= (uint64_t)opts->grace_ms;
    } else {
        s->missed = s->beat_in_tick ? 0 : s->missed + 1;
        hung = s->missed >= opts->miss;
    }
    s->beat_in_tick = 0;
    if (!hung) {
        return;
    }
    fprintf(stderr, SUP_TAG " child %ld hung (%s): SIGKILL\n", (long)s->pid,
            s->beats == 0 ? "no first heartbeat" : "missed heartbeats");
    if (kill(s->pid, SIGKILL) == -1 && errno != ESRCH) {
        fprintf(stderr, SUP_TAG " kill: %s\n", strerror(errno));
        return;
    }
    s->killing = 1;
    s->kill_detect_ms = now;
}

/* Forward SIGTERM to the child, give it term_ms, then SIGKILL. */
static void stop_child(sup_t *s, const sup_opts_t *opts)
{
    if (s->pid == -1) {
        return;
    }
    if (kill(s->pid, SIGTERM) == -1 && errno != ESRCH) {
        fprintf(stderr, SUP_TAG " kill(SIGTERM): %s\n", strerror(errno));
    }
    (void)kill(s->pid, SIGCONT);      /* a stopped child must run to exit  */
    int status = 0;
    for (int waited = 0; waited <= opts->term_ms; waited += 20) {
        pid_t result = waitpid(s->pid, &status, WNOHANG);
        if (result == s->pid || (result == -1 && errno != EINTR)) {
            s->pid = -1;
            return;
        }
        struct timespec ts = { 0, 20 * 1000000L };
        (void)nanosleep(&ts, NULL);
    }
    fprintf(stderr, SUP_TAG " child %ld ignored SIGTERM: SIGKILL\n", (long)s->pid);
    if (kill(s->pid, SIGKILL) == -1 && errno != ESRCH) {
        fprintf(stderr, SUP_TAG " kill(SIGKILL): %s\n", strerror(errno));
    }
    while (waitpid(s->pid, &status, 0) == -1 && errno == EINTR) {
    }
    s->pid = -1;
}

static int install_signals(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_handler = on_stop_signal;        /* no SA_RESTART: EINTR     */
    if (sigaction(SIGTERM, &action, NULL) == -1 ||
        sigaction(SIGINT, &action, NULL) == -1) {
        return -1;
    }
    action.sa_handler = on_child_signal;
    action.sa_flags = SA_NOCLDSTOP;
    if (sigaction(SIGCHLD, &action, NULL) == -1) {
        return -1;
    }
    action.sa_handler = SIG_IGN;
    action.sa_flags = 0;
    return sigaction(SIGPIPE, &action, NULL);
}

/* ================================================================ main == */
int main(int argc, char **argv)
{
    sup_opts_t opts;
    parse_options(argc, argv, &opts);
    /* the child finds us under this name (heartbeat_client.c) */
    if (setenv(PRIVGW_ENV_SUP_NAME, sup_name, 1) != 0) {
        fprintf(stderr, SUP_TAG " setenv(%s): %s\n", PRIVGW_ENV_SUP_NAME, strerror(errno));
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    sup_t s;
    memset(&s, 0, sizeof(s));
    s.pid = -1;
    s.backoff_cur = opts.backoff_ms;
#ifdef __QNX__
    s.timer_coid = -1;
#else
    s.hb_fd = -1;
#endif

    if (install_signals() != 0) {
        perror(SUP_TAG " sigaction");
        return 2;
    }
    raise_priority(&s, opts.prio);
    log_open(&s, &opts);
    if (platform_init(&s, &opts) != 0) {
        platform_close(&s);
        return 1;
    }
    if (!opts.quiet) {
        fprintf(stderr, SUP_TAG " supervising %s: heartbeat %d ms, %d misses, "
                "backoff %d ms, max restarts %ld, priority %d%s\n",
                opts.child_argv[0], opts.hb_ms, opts.miss, opts.backoff_ms,
                opts.max_restarts, opts.prio, s.restore_sched ? "" : " (not applied)");
    }

    s.respawn_at = 1;                           /* first start right away */
    uint64_t next_tick = now_ms() + (uint64_t)opts.hb_ms;
    while (!stop_requested && !s.done) {
        uint64_t now = now_ms();
        uint64_t wake = next_tick;
        if (s.pid == -1 && s.respawn_at != 0 && s.respawn_at < wake) {
            wake = s.respawn_at;
        }
        int timeout = (wake > now) ? (int)(wake - now) : 0;
        if (s.pid == -1 && s.respawn_at != 0 && s.respawn_at <= now) {
            timeout = 0;
        } else {
            platform_wait(&s, &opts, timeout);
        }
        if (stop_requested) {
            break;
        }
        reap_child(&s, &opts);
        now = now_ms();
        if (now >= next_tick) {
            tick(&s, &opts, now);
            next_tick += (uint64_t)opts.hb_ms;
            if (next_tick <= now) {               /* we were late: resync  */
                next_tick = now + (uint64_t)opts.hb_ms;
            }
        }
        if (s.pid == -1 && s.respawn_at != 0 && now >= s.respawn_at && !s.done) {
            int rc = spawn_child(&s, &opts);
            if (rc != 0) {
                fprintf(stderr, SUP_TAG " cannot start %s: %s\n",
                        opts.child_argv[0], strerror(rc));
                if (!s.spawned_once) {
                    s.done = 1;
                    s.exit_code = 1;
                } else {
                    s.respawn_at = now_ms() + BACKOFF_MAX_MS;
                }
            }
        }
    }

    if (stop_requested) {
        if (!opts.quiet) {
            fprintf(stderr, SUP_TAG " stopping: SIGTERM to the child\n");
        }
        stop_child(&s, &opts);
        s.exit_code = 0;
    }
    log_pending(&s, -1);
    platform_close(&s);
    if (s.log != NULL && fclose(s.log) != 0) {
        fprintf(stderr, SUP_TAG " closing log: %s\n", strerror(errno));
    }
    if (opts.pidfile != NULL && unlink(opts.pidfile) == -1 && errno != ENOENT) {
        fprintf(stderr, SUP_TAG " unlink %s: %s\n", opts.pidfile, strerror(errno));
    }
    return s.exit_code;
}

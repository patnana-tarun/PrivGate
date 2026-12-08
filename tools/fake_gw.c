/*
 * fake_gw.c
 * ----------------------------------------------------------------------------
 * Stand-in gateway for testing privgw-sup (tests/test_supervisor.sh, and on
 * the Pi before privgw itself is ready). Uses the real heartbeat client
 * (pkt_gateway/src/heartbeat_client.c), so the QNX pulse path and the Linux
 * fd path are exercised exactly as privgw uses them.
 *
 *   fake_gw [--hb-ms 100] [--exit-after MS] [--exit-code N]
 *           [--crash-after MS] [--hang-after MS] [--pidfile FILE] [-q]
 *
 *   --exit-after MS   exit(N) after MS milliseconds         (sup: "exit")
 *   --crash-after MS  abort() after MS milliseconds         (sup: "signal")
 *   --hang-after MS   stop beating but keep running         (sup: "hang")
 *   (none)            beat forever; SIGTERM/SIGINT end it with status 0
 *
 * Prints "fake_gw pid=<pid> PRIVGW_RESTARTS=<n> supervised=<0|1>" at start.
 * ----------------------------------------------------------------------------
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "../pkt_gateway/src/gw_api.h"

static volatile sig_atomic_t stop_requested;

static void on_stop(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* Parse "--opt N"; exits with status 2 on a bad value. */
static long number_arg(int argc, char **argv, int *index)
{
    if (*index + 1 >= argc) {
        fprintf(stderr, "fake_gw: %s needs a value\n", argv[*index]);
        exit(2);
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(argv[*index + 1], &end, 10);
    if (errno != 0 || end == argv[*index + 1] || *end != '\0' || value < 0) {
        fprintf(stderr, "fake_gw: bad value for %s\n", argv[*index]);
        exit(2);
    }
    (*index)++;
    return value;
}

int main(int argc, char **argv)
{
    long hb_ms = 100, exit_after = -1, crash_after = -1, hang_after = -1;
    int exit_code = 0, quiet = 0;
    const char *pidfile = NULL;

    for (int index = 1; index < argc; index++) {
        if (strcmp(argv[index], "--hb-ms") == 0) {
            hb_ms = number_arg(argc, argv, &index);
        } else if (strcmp(argv[index], "--exit-after") == 0) {
            exit_after = number_arg(argc, argv, &index);
        } else if (strcmp(argv[index], "--exit-code") == 0) {
            exit_code = (int)number_arg(argc, argv, &index);
        } else if (strcmp(argv[index], "--crash-after") == 0) {
            crash_after = number_arg(argc, argv, &index);
        } else if (strcmp(argv[index], "--hang-after") == 0) {
            hang_after = number_arg(argc, argv, &index);
        } else if (strcmp(argv[index], "--pidfile") == 0 && index + 1 < argc) {
            pidfile = argv[++index];
        } else if (strcmp(argv[index], "-q") == 0) {
            quiet = 1;
        } else {
            fprintf(stderr, "usage: fake_gw [--hb-ms MS] [--exit-after MS] "
                    "[--exit-code N] [--crash-after MS] [--hang-after MS] "
                    "[--pidfile FILE] [-q]\n");
            return 2;
        }
    }
    if (hb_ms < 1) {
        hb_ms = 1;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) == -1 || sigaction(SIGINT, &action, NULL) == -1) {
        perror("fake_gw: sigaction");
        return 1;
    }

    int supervised = getenv("PRIVGW_SUP") != NULL && strcmp(getenv("PRIVGW_SUP"), "1") == 0;
    if (pg_hb_init() != 0) {
        fprintf(stderr, "fake_gw: pg_hb_init failed (continuing)\n");
    }
    printf("fake_gw pid=%ld PRIVGW_RESTARTS=%u supervised=%d\n",
           (long)getpid(), pg_hb_restart_count(), supervised);
    fflush(stdout);
    if (pidfile != NULL) {
        FILE *file = fopen(pidfile, "w");
        if (file == NULL || fprintf(file, "%ld\n", (long)getpid()) < 0 || fclose(file) != 0) {
            fprintf(stderr, "fake_gw: pidfile %s: %s\n", pidfile, strerror(errno));
        }
    }

    long start = now_ms();
    uint32_t sequence = 0;
    int hanging = 0;
    while (!stop_requested) {
        long elapsed = now_ms() - start;
        if (exit_after >= 0 && elapsed >= exit_after) {
            if (!quiet) {
                printf("fake_gw: exiting with %d\n", exit_code);
            }
            pg_hb_close();
            return exit_code;
        }
        if (crash_after >= 0 && elapsed >= crash_after) {
            if (!quiet) {
                printf("fake_gw: abort()\n");
                fflush(stdout);
            }
#ifdef __linux__
            /* no core dump: a piped core handler (apport, systemd-coredump)
             * can take long enough to look like a hang */
            (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
            abort();
        }
        if (hang_after >= 0 && elapsed >= hang_after && !hanging) {
            hanging = 1;
            if (!quiet) {
                printf("fake_gw: hanging (no more heartbeats)\n");
                fflush(stdout);
            }
        }
        if (!hanging) {
            pg_hb_beat(sequence++);
        }
        struct timespec ts = { hb_ms / 1000, (hb_ms % 1000) * 1000000L };
        (void)nanosleep(&ts, NULL);           /* EINTR: loop re-checks */
    }
    if (!quiet) {
        printf("fake_gw: stopped by signal after %u beats\n", sequence);
    }
    pg_hb_close();
    return 0;
}

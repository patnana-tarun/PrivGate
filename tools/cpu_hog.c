/*
 * cpu_hog.c
 * ----------------------------------------------------------------------------
 * CPU load at a chosen real-time priority, for the PrivGate latency
 * scenarios (AT-5: hog at 10 / 20 / 30 against capture 21, pipeline 20).
 *
 *   cpu_hog -p PRIO [-t SEC] [-n THREADS] [-d DUTY%] [-q]
 *     -p PRIO     SCHED_RR priority 1..63 (required)
 *     -t SEC      run time, 0 = until SIGINT/SIGTERM (default 0)
 *     -n THREADS  busy threads, 0 = one per online CPU (default 0)
 *     -d DUTY     percent busy in every 10 ms period, 1..100 (default 100)
 *
 * Each thread spins for DUTY% of each 10 ms period and sleeps the rest.
 * On QNX priorities up to 63 need no special privilege (NFR-6). On Linux
 * SCHED_RR needs root/CAP_SYS_NICE; without it cpu_hog warns and runs at
 * normal priority. At the end it prints what it really did.
 * ----------------------------------------------------------------------------
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PERIOD_NS   10000000LL      /* 10 ms duty-cycle period            */
#define MAX_THREADS 64

typedef struct {
    pthread_t thread;
    int       started;
    int       realtime;            /* 1 if SCHED_RR was applied           */
    uint64_t  loops;
    int64_t   busy_ns;
} hog_t;

static volatile sig_atomic_t stop_requested;
static int     duty_percent = 100;
static int64_t deadline_ns;        /* 0 = no time limit                   */

static void on_stop(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static int64_t mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* Spin for duty% of each period until stopped or the deadline passes. */
static void *hog_main(void *argument)
{
    hog_t *hog = argument;
    volatile uint64_t sink = 0;
    int64_t busy_per_period = PERIOD_NS * duty_percent / 100;
    while (!stop_requested) {
        int64_t period_start = mono_ns();
        if (deadline_ns != 0 && period_start >= deadline_ns) {
            break;
        }
        int64_t busy_end = period_start + busy_per_period;
        while (mono_ns() < busy_end) {
            for (int spin = 0; spin < 1000; spin++) {
                sink += (uint64_t)spin;
            }
            hog->loops++;
        }
        hog->busy_ns += busy_per_period;
        if (duty_percent < 100) {
            int64_t rest = PERIOD_NS - busy_per_period;
            struct timespec ts = { 0, (long)rest };
            (void)nanosleep(&ts, NULL);
        }
    }
    (void)sink;
    return NULL;
}

static long parse_long(const char *option, const char *text, long min, long max)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < min || value > max) {
        fprintf(stderr, "cpu_hog: %s must be %ld..%ld\n", option, min, max);
        exit(2);
    }
    return value;
}

static void usage(void)
{
    fprintf(stderr, "usage: cpu_hog -p PRIO [-t SEC] [-n THREADS] [-d DUTY%%] [-q]\n");
}

int main(int argc, char **argv)
{
    int prio = -1, threads = 0, quiet = 0;
    long seconds = 0;
    int option;
    while ((option = getopt(argc, argv, "p:t:n:d:qh")) != -1) {
        switch (option) {
        case 'p': prio = (int)parse_long("-p", optarg, 1, 63); break;
        case 't': seconds = parse_long("-t", optarg, 0, 86400L * 7); break;
        case 'n': threads = (int)parse_long("-n", optarg, 0, MAX_THREADS); break;
        case 'd': duty_percent = (int)parse_long("-d", optarg, 1, 100); break;
        case 'q': quiet = 1; break;
        default:  usage(); return option == 'h' ? 0 : 2;
        }
    }
    if (prio < 0) {
        usage();
        return 2;
    }
    if (threads == 0) {
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        threads = (cpus > 0 && cpus <= MAX_THREADS) ? (int)cpus : 1;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = on_stop;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) == -1 || sigaction(SIGTERM, &action, NULL) == -1) {
        perror("cpu_hog: sigaction");
        return 1;
    }

    int64_t started = mono_ns();
    deadline_ns = (seconds > 0) ? started + (int64_t)seconds * 1000000000LL : 0;
    if (!quiet) {
        printf("cpu_hog: %d thread(s) at SCHED_RR %d, duty %d%%, %s\n", threads, prio,
               duty_percent, seconds > 0 ? "timed" : "until signal");
        fflush(stdout);
    }

    hog_t hogs[MAX_THREADS];
    memset(hogs, 0, sizeof(hogs));
    int realtime_count = 0;
    for (int index = 0; index < threads; index++) {
        pthread_attr_t attr;
        struct sched_param param;
        memset(&param, 0, sizeof(param));
        param.sched_priority = prio;
        int rc = pthread_attr_init(&attr);
        if (rc == 0) {
            rc = pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
        }
        if (rc == 0) {
            rc = pthread_attr_setschedpolicy(&attr, SCHED_RR);
        }
        if (rc == 0) {
            rc = pthread_attr_setschedparam(&attr, &param);
        }
        if (rc == 0) {
            rc = pthread_create(&hogs[index].thread, &attr, hog_main, &hogs[index]);
        }
        (void)pthread_attr_destroy(&attr);
        if (rc == 0) {
            hogs[index].realtime = 1;
            realtime_count++;
        } else {
            if (index == 0) {
                fprintf(stderr, "cpu_hog: warning: SCHED_RR %d refused (%s); "
                        "using normal scheduling\n", prio, strerror(rc));
            }
            rc = pthread_create(&hogs[index].thread, NULL, hog_main, &hogs[index]);
            if (rc != 0) {
                fprintf(stderr, "cpu_hog: pthread_create: %s\n", strerror(rc));
                stop_requested = 1;
                break;
            }
        }
        hogs[index].started = 1;
    }

    uint64_t loops = 0;
    int64_t busy = 0;
    int joined = 0;
    for (int index = 0; index < threads; index++) {
        if (!hogs[index].started) {
            continue;
        }
        int rc = pthread_join(hogs[index].thread, NULL);
        if (rc != 0) {
            fprintf(stderr, "cpu_hog: pthread_join: %s\n", strerror(rc));
            continue;
        }
        loops += hogs[index].loops;
        busy += hogs[index].busy_ns;
        joined++;
    }
    double elapsed = (double)(mono_ns() - started) / 1e9;
    printf("cpu_hog: done: %d thread(s), %d at SCHED_RR %d, duty %d%%, %.1f s, "
           "busy %.1f CPU-s, %llu spin loops\n", joined, realtime_count, prio,
           duty_percent, elapsed, (double)busy / 1e9, (unsigned long long)loops);
    return 0;
}

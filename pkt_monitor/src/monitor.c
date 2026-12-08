/*
 * monitor.c  -  pkt_monitor
 * ----------------------------------------------------------------------------
 * Live view of the pkt_server statistics, read from POSIX shared memory.
 *
 * Usage:   ./pkt_monitor            (Ctrl+C to stop)
 *
 * The monitor never sends a message to the server. It maps the object
 * STATS_SHM_NAME that the server created, takes the process-shared mutex
 * inside it, copies the counters and prints a line whenever they change.
 * Start it before or after the server: it waits until the object exists,
 * and notices when the server stops or is killed.
 *
 * Build:  qcc -Vgcc_ntoaarch64le -Wall -o pkt_monitor monitor.c \
 *             ../../common/pkt_stats.c
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "../../common/pkt_stats.h"

#define POLL_INTERVAL_MS  100

static volatile sig_atomic_t keep_running = 1;

static void handle_stop_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static void sleep_milliseconds(long milliseconds)
{
    struct timespec pause = { milliseconds / 1000, (milliseconds % 1000) * 1000000L };
    nanosleep(&pause, NULL);           /* Ctrl+C may cut it short: fine   */
}

static void print_time_prefix(void)
{
    time_t now = time(NULL);
    struct tm local;
    char text[16] = "--:--:--";
    if (localtime_r(&now, &local) != NULL) {
        strftime(text, sizeof(text), "%H:%M:%S", &local);
    }
    printf("[monitor] %s  ", text);
}

static void print_snapshot(const server_stats_t *snapshot)
{
    print_time_prefix();
    if (snapshot->state == STATS_STATE_WORKING) {
        printf("working on job %u  ", snapshot->current_job_id);
    } else {
        printf("%-7s  ", stats_state_text(snapshot->state));
    }
    printf("clients %u  jobs %llu  frames %llu  rejected %llu (L2 %llu, L3 %llu, "
           "L4 %llu)  masked %llu",
           snapshot->connected_clients,
           (unsigned long long)snapshot->jobs_done,
           (unsigned long long)snapshot->frames_total,
           (unsigned long long)snapshot->rejected_total,
           (unsigned long long)snapshot->rejected_per_layer[0],
           (unsigned long long)snapshot->rejected_per_layer[1],
           (unsigned long long)snapshot->rejected_per_layer[2],
           (unsigned long long)snapshot->masked_total);
    if (snapshot->last_job_id != 0) {
        printf("  | last job %u: %u frames, %.2f ms", snapshot->last_job_id,
               snapshot->last_job_frames, snapshot->last_job_usec / 1000.0);
    }
    printf("\n");
    fflush(stdout);
}

int main(void)
{
    struct sigaction stop_action;
    memset(&stop_action, 0, sizeof(stop_action));
    stop_action.sa_handler = handle_stop_signal;
    if (sigaction(SIGINT, &stop_action, NULL) == -1 ||
        sigaction(SIGTERM, &stop_action, NULL) == -1) {
        perror("[monitor] sigaction");
        return EXIT_FAILURE;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);    /* Momentics console: line by line */

    server_stats_t *shared = NULL;
    uint32_t last_update = 0;
    pid_t    reported_end_pid = 0;      /* stopped/killed server reported */
    int      waiting_reported = 0;

    while (keep_running) {
        if (shared == NULL) {
            shared = stats_open();
            if (shared == NULL) {
                if (!waiting_reported) {
                    printf("[monitor] waiting for pkt_server to create shared memory "
                           "\"%s\" ...\n", STATS_SHM_NAME);
                    waiting_reported = 1;
                }
                sleep_milliseconds(500);
                continue;
            }
            last_update = UINT32_MAX;    /* print the first snapshot      */
        }

        server_stats_t snapshot;
        if (stats_snapshot(shared, &snapshot) != 0) {
            sleep_milliseconds(POLL_INTERVAL_MS);
            continue;
        }

        /* A killed server leaves its object behind until the next server
         * removes it. Report the end of a server once, then wait quietly. */
        int server_gone = kill(snapshot.server_pid, 0) == -1 && errno == ESRCH;
        int server_ended = server_gone || snapshot.state == STATS_STATE_STOPPED;
        if (server_ended && snapshot.server_pid == reported_end_pid) {
            stats_close(shared);
            shared = NULL;
            sleep_milliseconds(500);
            continue;
        }
        if (last_update == UINT32_MAX) {
            printf("[monitor] mapped shared memory \"%s\" (%zu bytes) of server pid %d\n",
                   STATS_SHM_NAME, sizeof(server_stats_t), (int)snapshot.server_pid);
            waiting_reported = 0;
        }
        if (snapshot.update_count != last_update) {
            last_update = snapshot.update_count;
            print_snapshot(&snapshot);
        }

        if (server_ended) {
            print_time_prefix();
            printf("server pid %d %s\n", (int)snapshot.server_pid,
                   snapshot.state == STATS_STATE_STOPPED ? "stopped" : "is gone (killed?)");
            reported_end_pid = snapshot.server_pid;
            stats_close(shared);
            shared = NULL;
            sleep_milliseconds(500);
            continue;
        }
        sleep_milliseconds(POLL_INTERVAL_MS);
    }

    stats_close(shared);
    printf("\n[monitor] stopped\n");
    return EXIT_SUCCESS;
}

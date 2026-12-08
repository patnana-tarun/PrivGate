/*
 * test_stats.c  -  Linux test of the shared-memory statistics (pkt_stats.c)
 *
 *   1. the "server" creates the object and writes a value
 *   2. a separate process opens it and reads the value back
 *   3. two processes each add 1 to a counter 100,000 times under the
 *      process-shared mutex; the total must be exactly 200,000
 *   4. after stats_destroy() the object can no longer be opened
 */
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include "../common/pkt_stats.h"

#define WORKERS         2
#define ADDS_PER_WORKER 100000u

static int failures;

static void check(int condition, const char *what)
{
    printf("[stats-test] %-52s %s\n", what, condition ? "OK" : "FAIL");
    failures += !condition;
}

/* Child process: its own shm_open + mmap, as pkt_monitor does. */
static int run_child(int add_count)
{
    server_stats_t *stats = stats_open();
    if (stats == NULL) {
        return 2;
    }
    if (add_count == 0) {
        server_stats_t snapshot;
        int ok = stats_snapshot(stats, &snapshot) == 0 && snapshot.jobs_done == 7 &&
                 snapshot.server_pid == getppid();
        stats_close(stats);
        return ok ? 0 : 1;
    }
    for (int add = 0; add < add_count; add++) {
        if (stats_lock(stats) != 0) {
            return 3;
        }
        stats->frames_total++;           /* read-modify-write: needs the lock */
        stats_unlock(stats);
    }
    stats_close(stats);
    return 0;
}

static int child_exit_code(pid_t child)
{
    int status = 0;
    if (waitpid(child, &status, 0) == -1 || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

int main(void)
{
    server_stats_t *stats = stats_create();
    check(stats != NULL, "server creates " STATS_SHM_NAME);
    if (stats == NULL) {
        return EXIT_FAILURE;
    }
    stats_lock(stats);
    stats->jobs_done = 7;
    stats_unlock(stats);

    pid_t reader = fork();
    if (reader == 0) {
        _exit(run_child(0));
    }
    check(child_exit_code(reader) == 0, "other process maps it and reads jobs_done = 7");

    pid_t workers[WORKERS];
    for (int worker = 0; worker < WORKERS; worker++) {
        workers[worker] = fork();
        if (workers[worker] == 0) {
            _exit(run_child(ADDS_PER_WORKER));
        }
    }
    int workers_ok = 1;
    for (int worker = 0; worker < WORKERS; worker++) {
        workers_ok &= child_exit_code(workers[worker]) == 0;
    }
    check(workers_ok, "2 processes add 100,000 each under the mutex");
    server_stats_t snapshot;
    check(stats_snapshot(stats, &snapshot) == 0 &&
          snapshot.frames_total == WORKERS * ADDS_PER_WORKER,
          "total is exactly 200,000 (no lost updates)");

    stats_destroy(stats);
    errno = 0;
    server_stats_t *after = stats_open();
    check(after == NULL && errno == ENOENT, "object removed after stats_destroy()");
    stats_close(after);

    printf("[stats-test] %s\n", failures == 0 ? "ALL CHECKS PASSED" : "SOME CHECKS FAILED");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

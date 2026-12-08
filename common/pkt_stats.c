/*
 * pkt_stats.c  -  server statistics in POSIX shared memory (see pkt_stats.h)
 */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "pkt_stats.h"

#define STATS_LOCK_TIMEOUT_SEC  1

static server_stats_t *map_object(int fd)
{
    void *memory = mmap(NULL, sizeof(server_stats_t), PROT_READ | PROT_WRITE,
                        MAP_SHARED, fd, 0);
    return (memory == MAP_FAILED) ? NULL : (server_stats_t *)memory;
}

/* ---------------------------------------------------------- server side -- */
server_stats_t *stats_create(void)
{
    /* A server that crashed may have left the old object behind. Only one
     * server can run (name_attach succeeded), so it is safe to remove it. */
    if (shm_unlink(STATS_SHM_NAME) == -1 && errno != ENOENT) {
        fprintf(stderr, "[stats] shm_unlink(%s): %s\n", STATS_SHM_NAME, strerror(errno));
    }

    int fd = shm_open(STATS_SHM_NAME, O_RDWR | O_CREAT | O_EXCL, 0666);
    if (fd == -1) {
        fprintf(stderr, "[stats] shm_open(%s): %s\n", STATS_SHM_NAME, strerror(errno));
        return NULL;
    }
    /* umask may have removed write access; readers must be able to lock
     * the mutex, which writes to the shared memory. */
    if (fchmod(fd, 0666) == -1) {
        fprintf(stderr, "[stats] fchmod: %s\n", strerror(errno));
    }
    if (ftruncate(fd, sizeof(server_stats_t)) == -1) {
        fprintf(stderr, "[stats] ftruncate: %s\n", strerror(errno));
        close(fd);
        shm_unlink(STATS_SHM_NAME);
        return NULL;
    }
    server_stats_t *stats = map_object(fd);
    close(fd);                                   /* the mapping stays valid */
    if (stats == NULL) {
        fprintf(stderr, "[stats] mmap: %s\n", strerror(errno));
        shm_unlink(STATS_SHM_NAME);
        return NULL;
    }

    memset(stats, 0, sizeof(*stats));
    pthread_mutexattr_t attributes;
    int error = pthread_mutexattr_init(&attributes);
    if (error == 0) {
        error = pthread_mutexattr_setpshared(&attributes, PTHREAD_PROCESS_SHARED);
        if (error == 0) {
            error = pthread_mutex_init(&stats->lock, &attributes);
        }
        pthread_mutexattr_destroy(&attributes);
    }
    if (error != 0) {
        fprintf(stderr, "[stats] process-shared mutex: %s\n", strerror(error));
        munmap(stats, sizeof(*stats));
        shm_unlink(STATS_SHM_NAME);
        return NULL;
    }

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    stats->server_pid  = getpid();
    stats->state       = STATS_STATE_IDLE;
    stats->started_sec = (uint64_t)now.tv_sec;
    stats->version     = STATS_VERSION;
    __sync_synchronize();          /* all fields visible before the magic */
    stats->magic       = STATS_MAGIC;            /* last: object is ready   */
    return stats;
}

void stats_destroy(server_stats_t *stats)
{
    if (stats == NULL) {
        return;
    }
    if (stats_lock(stats) == 0) {
        stats->state = STATS_STATE_STOPPED;  /* readers still mapped see it */
        stats->update_count++;
        stats_unlock(stats);
    }
    munmap(stats, sizeof(*stats));
    if (shm_unlink(STATS_SHM_NAME) == -1) {
        fprintf(stderr, "[stats] shm_unlink: %s\n", strerror(errno));
    }
}

/* ---------------------------------------------------------- reader side -- */
server_stats_t *stats_open(void)
{
    int fd = shm_open(STATS_SHM_NAME, O_RDWR, 0);
    if (fd == -1) {
        return NULL;                             /* errno from shm_open     */
    }
    struct stat info;
    if (fstat(fd, &info) == -1 || (size_t)info.st_size < sizeof(server_stats_t)) {
        close(fd);
        errno = EINVAL;                          /* not created by us yet   */
        return NULL;
    }
    server_stats_t *stats = map_object(fd);
    int map_error = errno;
    close(fd);
    if (stats == NULL) {
        errno = map_error;
        return NULL;
    }
    if (stats->magic != STATS_MAGIC || stats->version != STATS_VERSION) {
        munmap(stats, sizeof(*stats));
        errno = EINVAL;
        return NULL;
    }
    return stats;
}

void stats_close(server_stats_t *stats)
{
    if (stats != NULL) {
        munmap(stats, sizeof(*stats));
    }
}

/* ----------------------------------------------------------------- both -- */
int stats_lock(server_stats_t *stats)
{
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += STATS_LOCK_TIMEOUT_SEC;
    int error = pthread_mutex_timedlock(&stats->lock, &deadline);
    if (error != 0) {
        fprintf(stderr, "[stats] lock: %s\n", strerror(error));
        return -1;
    }
    return 0;
}

void stats_unlock(server_stats_t *stats)
{
    pthread_mutex_unlock(&stats->lock);
}

int stats_snapshot(server_stats_t *stats, server_stats_t *copy)
{
    if (stats_lock(stats) != 0) {
        return -1;
    }
    memcpy(copy, stats, sizeof(*copy));   /* copy->lock is never used      */
    stats_unlock(stats);
    return 0;
}

const char *stats_state_text(uint32_t state)
{
    switch (state) {
    case STATS_STATE_IDLE:    return "idle";
    case STATS_STATE_WORKING: return "working";
    case STATS_STATE_STOPPED: return "stopped";
    default:                  return "unknown";
    }
}

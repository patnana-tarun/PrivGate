/*
 * pkt_stats.h
 * ----------------------------------------------------------------------------
 * Server statistics published in POSIX shared memory.
 *
 * The server creates the object STATS_SHM_NAME (on QNX it appears as
 * /dev/shmem/pkt_sanitizer_stats) and updates it after every job. Any other
 * process - pkt_monitor, or pkt_client after its job - maps the same memory
 * and reads the numbers directly: no message is sent to the server.
 *
 *   server   shm_open(O_CREAT) + ftruncate + mmap   -> writes
 *   readers  shm_open(O_RDWR)  + mmap               -> read a snapshot
 *
 * Writer and readers are different processes, so the structure carries its
 * own pthread mutex created with PTHREAD_PROCESS_SHARED. Every access takes
 * that mutex, so a reader never sees a half-updated set of counters.
 *
 * POSIX only (no QNX-specific calls), so it can also be tested on Linux.
 * ----------------------------------------------------------------------------
 */
#ifndef PKT_STATS_H
#define PKT_STATS_H

#include <stdint.h>
#include <pthread.h>
#include <sys/types.h>

#define STATS_SHM_NAME   "/pkt_sanitizer_stats"
#define STATS_MAGIC      0x504B5354u       /* "PKST": object is ours        */
#define STATS_VERSION    1u

typedef enum {
    STATS_STATE_IDLE = 0,     /* waiting for a client                       */
    STATS_STATE_WORKING,      /* the 3 layer threads are running a job      */
    STATS_STATE_STOPPED       /* server exited; the object is being removed */
} stats_state_t;

typedef struct {
    uint32_t        magic;               /* STATS_MAGIC once initialised     */
    uint32_t        version;
    pthread_mutex_t lock;                /* PTHREAD_PROCESS_SHARED           */

    /* --- everything below is only read or written with lock held --- */
    pid_t           server_pid;
    uint32_t        state;               /* stats_state_t                    */
    uint32_t        update_count;        /* +1 on every change               */
    uint64_t        started_sec;         /* CLOCK_REALTIME at server start   */
    uint32_t        connected_clients;
    uint32_t        current_job_id;      /* job being processed, 0 if idle   */

    uint64_t        jobs_done;           /* totals since the server started  */
    uint64_t        frames_total;
    uint64_t        bytes_total;
    uint64_t        rejected_total;
    uint64_t        rejected_per_layer[3];   /* [0]=L2, [1]=L3, [2]=L4       */
    uint64_t        masked_total;

    uint32_t        last_job_id;         /* the most recent finished job     */
    uint32_t        last_job_frames;
    uint32_t        last_job_rejected;
    uint32_t        last_job_masked;
    uint32_t        last_job_usec;       /* time spent in the 3 threads      */
} server_stats_t;

/* ---- server side ---- */
/* Create (or re-create after a crash) the object and map it.
 * Returns NULL on error; the server then simply runs without statistics. */
server_stats_t *stats_create(void);
/* Mark the server stopped, unmap and remove the object. */
void stats_destroy(server_stats_t *stats);

/* ---- reader side ---- */
/* Map an existing object. Returns NULL (errno set) if the server is not
 * running or the object is not ours. */
server_stats_t *stats_open(void);
void stats_close(server_stats_t *stats);

/* ---- both ---- */
/* Lock with a 1 s timeout so a reader can never hang on a dead server.
 * Returns 0 when locked, -1 otherwise. */
int  stats_lock(server_stats_t *stats);
void stats_unlock(server_stats_t *stats);
/* Copy the whole structure under the lock. Returns 0 on success. */
int  stats_snapshot(server_stats_t *stats, server_stats_t *copy);

const char *stats_state_text(uint32_t state);

#endif /* PKT_STATS_H */

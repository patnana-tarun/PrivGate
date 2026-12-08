/*
 * server.c  -  pkt_server
 * ----------------------------------------------------------------------------
 * QNX server of the "Network Packet Header Stripper & Payload Sanitizer".
 *
 *  1. Registers the name "pkt_sanitizer" with name_attach() so the client
 *     can find it with name_open().
 *  2. Waits in MsgReceive() for:
 *       _IO_CONNECT         sent by name_open()          -> reply EOK
 *       MSG_SUBMIT_FRAMES   header + IOV of >= 64 KB     -> MsgReadv the rest,
 *                           reply at once with a job id, run the 3 layer
 *                           threads, then fire the client's registered pulse
 *                           with MsgDeliverEvent() (asynchronous response)
 *       MSG_FETCH_RESULT    -> MsgReplyv() with a 3-part IOV:
 *                           result header + frame table + sanitized frames
 *       disconnect pulse    -> ConnectDetach() the client's server connection
 *  3. Publishes its statistics in POSIX shared memory (pkt_stats.c), so
 *     pkt_monitor and pkt_client can read them without sending a message.
 *  4. Ctrl+C stops the server cleanly.
 *
 * Only one job is held at a time (the next SUBMIT replaces it), which is all
 * one client needs and keeps the server simple.
 *
 * Build:  qcc -Vgcc_ntoaarch64le -Wall -o pkt_server server.c \
 *             layer_pipeline.c ../../common/pkt_layers.c
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include <sys/iomsg.h>
#include "../../common/pkt_common.h"
#include "../../common/pkt_stats.h"
#include "layer_pipeline.h"

#define DELIVER_EVENT_RETRIES  3

/* Every message the server can receive starts with a 16-bit type, so one
 * union is enough as the receive buffer. */
typedef union {
    uint16_t       type;
    struct _pulse  pulse;
    submit_msg_t   submit;
    fetch_msg_t    fetch;
} server_receive_buffer_t;

typedef enum { JOB_EMPTY, JOB_DONE } job_state_t;

/* The one job the server currently holds. */
typedef struct {
    job_state_t     state;
    uint32_t        job_id;
    frame_desc_t   *frame_table;
    uint8_t        *frame_blob;
    uint32_t        frame_count;
    uint32_t        blob_bytes;
    pipeline_job_t  pipeline;          /* results: bitmask, counters        */
} server_job_t;

static volatile sig_atomic_t keep_running = 1;
static server_job_t current_job;
static uint32_t     next_job_id = 1;
static server_stats_t *shared_stats;  /* NULL if shared memory unavailable */

/* ------------------------------------------------------------- helpers -- */
static void handle_stop_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;                /* MsgReceive() returns EINTR          */
}

/* Reply with an error to a client; errors here are only logged because the
 * client may already have gone away. */
static void reply_error(rcvid_t receive_id, int error_code, const char *reason)
{
    fprintf(stderr, "[server] rejecting request: %s (%s)\n",
            reason, strerror(error_code));
    if (MsgError(receive_id, error_code) == -1) {
        fprintf(stderr, "[server] MsgError failed: %s\n", strerror(errno));
    }
}

static void free_current_job(void)
{
    free(current_job.frame_table);
    free(current_job.frame_blob);
    memset(&current_job, 0, sizeof(current_job));
    current_job.state = JOB_EMPTY;
}

/* Check that every frame descriptor points inside the received blob. */
static int frame_table_is_valid(const frame_desc_t *frame_table,
                                uint32_t frame_count, uint32_t blob_bytes)
{
    for (uint32_t index = 0; index < frame_count; index++) {
        const frame_desc_t *descriptor = &frame_table[index];
        if (descriptor->captured_len == 0 ||
            descriptor->captured_len > MAX_FRAME_BYTES ||
            (uint64_t)descriptor->blob_offset + descriptor->captured_len > blob_bytes) {
            fprintf(stderr, "[server] frame %u has an invalid offset/length\n", index);
            return 0;
        }
    }
    return 1;
}

static void print_job_summary(const server_job_t *job)
{
    static const char *const layer_names[3] =
        { "L2 Ethernet thread", "L3 IPv4 thread   ", "L4 TCP/UDP thread " };
    printf("\n[server] job %u finished: %u frames, %u rejected, "
           "%u sensitive field(s) masked\n", job->job_id, job->frame_count,
           job->pipeline.rejected_count, job->pipeline.total_masked_fields);
    for (int layer = 0; layer < 3; layer++) {
        printf("[server]   %s handled %u frames, rejected %u\n", layer_names[layer],
               job->pipeline.frames_done_per_layer[layer],
               job->pipeline.rejected_per_layer[layer]);
    }
}

/* ------------------------------------------- shared-memory statistics -- */
static void stats_client_change(int delta)
{
    if (shared_stats == NULL || stats_lock(shared_stats) != 0) {
        return;
    }
    if (delta > 0 || shared_stats->connected_clients > 0) {
        shared_stats->connected_clients += (uint32_t)delta;
    }
    shared_stats->update_count++;
    stats_unlock(shared_stats);
}

static void stats_job_started(uint32_t job_id)
{
    if (shared_stats == NULL || stats_lock(shared_stats) != 0) {
        return;
    }
    shared_stats->state          = STATS_STATE_WORKING;
    shared_stats->current_job_id = job_id;
    shared_stats->update_count++;
    stats_unlock(shared_stats);
}

/* job == NULL: the job failed, only go back to idle. */
static void stats_job_finished(const server_job_t *job, uint32_t elapsed_usec)
{
    if (shared_stats == NULL || stats_lock(shared_stats) != 0) {
        return;
    }
    if (job != NULL) {
        const pipeline_job_t *pipeline = &job->pipeline;
        shared_stats->jobs_done++;
        shared_stats->frames_total   += job->frame_count;
        shared_stats->bytes_total    += job->blob_bytes;
        shared_stats->rejected_total += pipeline->rejected_count;
        shared_stats->masked_total   += pipeline->total_masked_fields;
        for (int layer = 0; layer < 3; layer++) {
            shared_stats->rejected_per_layer[layer] += pipeline->rejected_per_layer[layer];
        }
        shared_stats->last_job_id       = job->job_id;
        shared_stats->last_job_frames   = job->frame_count;
        shared_stats->last_job_rejected = pipeline->rejected_count;
        shared_stats->last_job_masked   = pipeline->total_masked_fields;
        shared_stats->last_job_usec     = elapsed_usec;
    }
    shared_stats->state          = STATS_STATE_IDLE;
    shared_stats->current_job_id = 0;
    shared_stats->update_count++;
    stats_unlock(shared_stats);
}

static uint32_t microseconds_since(const struct timespec *start)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint32_t)((now.tv_sec - start->tv_sec) * 1000000L +
                      (now.tv_nsec - start->tv_nsec) / 1000L);
}

/* Fire the client's registered pulse, retrying briefly on temporary errors. */
static void deliver_done_event(rcvid_t receive_id, struct sigevent *done_event,
                               uint32_t job_id, uint32_t rejected_count)
{
    /* Allowed because the client marked the event SIGEV_MAKE_UPDATEABLE. */
    done_event->sigev_value.sival_int = PULSE_VALUE_PACK(job_id, rejected_count);

    for (int attempt = 1; attempt <= DELIVER_EVENT_RETRIES; attempt++) {
        if (MsgDeliverEvent(receive_id, done_event) != -1) {
            printf("[server] job %u: completion pulse sent to client\n", job_id);
            return;
        }
        fprintf(stderr, "[server] MsgDeliverEvent attempt %d failed: %s\n",
                attempt, strerror(errno));
        if (errno != EAGAIN && errno != EINTR) {
            break;                    /* e.g. ESRCH: client no longer there */
        }
        usleep(100 * 1000);
    }
    fprintf(stderr, "[server] job %u: could not notify the client\n", job_id);
}

/* ------------------------------------------------------- SUBMIT handler -- */
static void handle_submit(rcvid_t receive_id, const submit_msg_t *submit,
                          const struct _msg_info *message_info)
{
    struct sigevent done_event = submit->done_event;   /* keep our own copy */
    uint32_t frame_count = submit->frame_count;
    uint32_t blob_bytes  = submit->blob_bytes;
    size_t   table_bytes = frame_count * sizeof(frame_desc_t);
    size_t   expected_total = sizeof(submit_msg_t) + table_bytes + blob_bytes;

    /* --- validate the request header before allocating anything --- */
    if ((size_t)message_info->msglen < sizeof(submit_msg_t)) {
        reply_error(receive_id, EBADMSG, "SUBMIT header too short");
        return;
    }
    if (frame_count == 0 || frame_count > MAX_FRAMES) {
        reply_error(receive_id, EINVAL, "frame count out of range");
        return;
    }
    if (blob_bytes < MIN_PAYLOAD_BYTES || blob_bytes > MAX_BATCH_BYTES) {
        reply_error(receive_id, EMSGSIZE, "payload must be 64 KB .. 1 MB");
        return;
    }
    if ((size_t)message_info->srcmsglen != expected_total) {
        reply_error(receive_id, EBADMSG, "message size does not match header");
        return;
    }

    /* --- replace any previous job and copy in the rest of the IOV --- */
    free_current_job();
    current_job.frame_table = malloc(table_bytes);
    current_job.frame_blob  = malloc(blob_bytes);
    if (current_job.frame_table == NULL || current_job.frame_blob == NULL) {
        free_current_job();
        reply_error(receive_id, ENOMEM, "cannot allocate job buffers");
        return;
    }

    iov_t read_iov[2];
    SETIOV(&read_iov[0], current_job.frame_table, table_bytes);
    SETIOV(&read_iov[1], current_job.frame_blob,  blob_bytes);
    ssize_t bytes_read = MsgReadv(receive_id, read_iov, 2, sizeof(submit_msg_t));
    if (bytes_read != (ssize_t)(table_bytes + blob_bytes)) {
        int error_code = (bytes_read == -1) ? errno : EBADMSG;
        free_current_job();
        reply_error(receive_id, error_code, "MsgReadv of frame data failed");
        return;
    }
    if (!frame_table_is_valid(current_job.frame_table, frame_count, blob_bytes)) {
        free_current_job();
        reply_error(receive_id, EINVAL, "frame table points outside the payload");
        return;
    }

    current_job.job_id      = next_job_id++;
    current_job.frame_count = frame_count;
    current_job.blob_bytes  = blob_bytes;
    printf("\n[server] job %u received: %u frames, %u payload bytes "
           "(+%zu bytes frame table) via IOV\n", current_job.job_id,
           frame_count, blob_bytes, table_bytes);

    /* --- reply immediately: the client is unblocked while we work --- */
    submit_reply_t submit_reply = { .status = EOK, .job_id = current_job.job_id };
    if (MsgReply(receive_id, EOK, &submit_reply, sizeof(submit_reply)) == -1) {
        fprintf(stderr, "[server] MsgReply(SUBMIT) failed: %s; job dropped\n",
                strerror(errno));
        free_current_job();
        return;
    }

    /* --- process with the 3 layer threads --- */
    pipeline_job_t *pipeline = &current_job.pipeline;
    pipeline->frame_table    = current_job.frame_table;
    pipeline->frame_blob     = current_job.frame_blob;
    pipeline->frame_count    = frame_count;
    pipeline->showcase_index = (submit->showcase_index >= 0 &&
                                (uint32_t)submit->showcase_index < frame_count)
                               ? submit->showcase_index : -1;

    struct timespec started;
    clock_gettime(CLOCK_MONOTONIC, &started);
    stats_job_started(current_job.job_id);
    if (pipeline_run(pipeline) != 0) {
        fprintf(stderr, "[server] job %u: layer threads could not run\n",
                current_job.job_id);
        stats_job_finished(NULL, 0);
        free_current_job();
        return;                       /* client times out waiting the pulse */
    }
    current_job.state = JOB_DONE;
    stats_job_finished(&current_job, microseconds_since(&started));
    print_job_summary(&current_job);

    /* --- asynchronous response: fire the client's event --- */
    deliver_done_event(receive_id, &done_event, current_job.job_id,
                       pipeline->rejected_count);
}

/* -------------------------------------------------------- FETCH handler -- */
static void handle_fetch(rcvid_t receive_id, const fetch_msg_t *fetch,
                         const struct _msg_info *message_info)
{
    if ((size_t)message_info->msglen < sizeof(fetch_msg_t)) {
        reply_error(receive_id, EBADMSG, "FETCH message too short");
        return;
    }
    if (current_job.state != JOB_DONE || fetch->job_id != current_job.job_id) {
        reply_error(receive_id, ENOENT, "no finished job with that id");
        return;
    }

    result_hdr_t result_header;
    memset(&result_header, 0, sizeof(result_header));
    result_header.status              = EOK;
    result_header.job_id              = current_job.job_id;
    result_header.frame_count         = (uint16_t)current_job.frame_count;
    result_header.rejected_count      = (uint16_t)current_job.pipeline.rejected_count;
    result_header.blob_bytes          = current_job.blob_bytes;
    result_header.total_masked_fields = current_job.pipeline.total_masked_fields;
    result_header.worker_thread_count = 3;
    memcpy(result_header.rejected_bitmask, current_job.pipeline.rejected_bitmask,
           sizeof(result_header.rejected_bitmask));

    /* 3-part IOV reply: summary + per-frame results + sanitized frames */
    iov_t reply_iov[3];
    SETIOV(&reply_iov[0], &result_header, sizeof(result_header));
    SETIOV(&reply_iov[1], current_job.frame_table,
           current_job.frame_count * sizeof(frame_desc_t));
    SETIOV(&reply_iov[2], current_job.frame_blob, current_job.blob_bytes);

    if (MsgReplyv(receive_id, EOK, reply_iov, 3) == -1) {
        fprintf(stderr, "[server] MsgReplyv(FETCH) failed: %s\n", strerror(errno));
        return;                       /* keep the job so the client may retry */
    }
    printf("[server] job %u: results sent to client via IOV\n", current_job.job_id);
    free_current_job();
}

/* ================================================================ main == */
int main(void)
{
    /* Print line by line, also into a pipe or the Momentics console, so the
     * three layer threads' lines and stderr stay in order. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction stop_action;
    memset(&stop_action, 0, sizeof(stop_action));
    stop_action.sa_handler = handle_stop_signal;   /* no SA_RESTART: we want EINTR */
    if (sigaction(SIGINT, &stop_action, NULL) == -1 ||
        sigaction(SIGTERM, &stop_action, NULL) == -1) {
        perror("[server] sigaction");
        return EXIT_FAILURE;
    }

    name_attach_t *attach = name_attach(NULL, SERVER_NAME, 0);
    if (attach == NULL) {
        int attach_error = errno;
        fprintf(stderr, "[server] name_attach(\"%s\") failed: %s\n",
                SERVER_NAME, strerror(attach_error));
        if (attach_error == EPERM || attach_error == EACCES) {
            fprintf(stderr, "         This user may not create public channels. "
                    "Run the server as root (su, password root).\n");
        } else if (attach_error == EEXIST) {
            fprintf(stderr, "         Another pkt_server is already running.\n");
        }
        return EXIT_FAILURE;
    }
    printf("[server] registered as \"%s\", waiting for clients (Ctrl+C to stop)\n",
           SERVER_NAME);

    shared_stats = stats_create();
    if (shared_stats != NULL) {
        printf("[server] statistics published in shared memory \"%s\"\n",
               STATS_SHM_NAME);
    } else {
        fprintf(stderr, "[server] running without shared-memory statistics\n");
    }

    server_receive_buffer_t receive_buffer;
    struct _msg_info message_info;

    while (keep_running) {
        rcvid_t receive_id = MsgReceive(attach->chid, &receive_buffer,
                                    sizeof(receive_buffer), &message_info);
        if (receive_id == -1) {
            if (errno == EINTR) {
                continue;             /* signal: loop re-checks keep_running */
            }
            fprintf(stderr, "[server] MsgReceive failed: %s\n", strerror(errno));
            usleep(100 * 1000);       /* avoid a busy loop, then retry       */
            continue;
        }

        if (receive_id == 0) {        /* ---------------- pulse ---------------- */
            switch (receive_buffer.pulse.code) {
            case _PULSE_CODE_DISCONNECT:
                /* A client called name_close() or exited. */
                if (ConnectDetach(receive_buffer.pulse.scoid) == -1) {
                    fprintf(stderr, "[server] ConnectDetach: %s\n", strerror(errno));
                }
                printf("[server] client disconnected\n");
                stats_client_change(-1);
                break;
            case _PULSE_CODE_UNBLOCK:
                break;                /* we always reply at once; nothing to do */
            default:
                break;
            }
            continue;
        }

        /* ------------------------------------------------- messages ---- */
        if (receive_buffer.type == _IO_CONNECT) {
            /* Sent by the client's name_open(): accept the connection. */
            if (MsgReply(receive_id, EOK, NULL, 0) == -1) {
                fprintf(stderr, "[server] MsgReply(_IO_CONNECT): %s\n", strerror(errno));
            } else {
                printf("[server] client connected\n");
                stats_client_change(+1);
            }
            continue;
        }
        if (receive_buffer.type > _IO_BASE && receive_buffer.type <= _IO_MAX) {
            reply_error(receive_id, ENOSYS, "unsupported system I/O message");
            continue;
        }

        switch (receive_buffer.type) {
        case MSG_SUBMIT_FRAMES:
            handle_submit(receive_id, &receive_buffer.submit, &message_info);
            break;
        case MSG_FETCH_RESULT:
            handle_fetch(receive_id, &receive_buffer.fetch, &message_info);
            break;
        default:
            reply_error(receive_id, ENOSYS, "unknown message type");
            break;
        }
    }

    printf("\n[server] stopping\n");
    free_current_job();
    stats_destroy(shared_stats);
    if (name_detach(attach, 0) == -1) {
        fprintf(stderr, "[server] name_detach failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

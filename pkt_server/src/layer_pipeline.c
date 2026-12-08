/*
 * layer_pipeline.c
 * ----------------------------------------------------------------------------
 * Three-thread layer pipeline. See layer_pipeline.h for the overall picture.
 *
 * Synchronisation (all through one mutex + one condition variable):
 *   layer_done[L]      frames finished by layer L. Layer L+1 may start
 *                      frame i only once layer_done[L] > i.
 *   threads_finished   incremented by each thread as it exits; the caller
 *                      waits on the condition variable until it reaches 3,
 *                      then joins the threads.
 *   frame status, rejected bitmask and counters are only changed while
 *   holding the mutex.
 * Each thread only writes the header bytes of its own layer, so the bulk
 * memset()/sanitize work happens outside the lock.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include "layer_pipeline.h"
#include "../../common/pkt_layers.h"

#define LAYER_COUNT           3
#define THREAD_CREATE_RETRIES 3

enum { LAYER_2 = 0, LAYER_3 = 1, LAYER_4 = 2 };

static const char *const layer_thread_names[LAYER_COUNT] =
    { "L2 Ethernet thread", "L3 IPv4 thread", "L4 TCP/UDP thread" };

typedef struct {
    pipeline_job_t  *job;
    frame_layers_t  *frame_layers;            /* decoded fields, per frame  */
    pthread_mutex_t  state_lock;
    pthread_cond_t   state_changed;
    uint32_t         layer_done[LAYER_COUNT];
    uint32_t         threads_finished;
    int              aborted;                 /* set if startup failed      */
} pipeline_state_t;

/* -------------------------------------------------------------- helpers -- */
static void lock_state(pipeline_state_t *state)
{
    int result = pthread_mutex_lock(&state->state_lock);
    if (result != 0) {
        fprintf(stderr, "[pipeline] pthread_mutex_lock: %s\n", strerror(result));
    }
}

static void unlock_state(pipeline_state_t *state)
{
    int result = pthread_mutex_unlock(&state->state_lock);
    if (result != 0) {
        fprintf(stderr, "[pipeline] pthread_mutex_unlock: %s\n", strerror(result));
    }
}

static void wake_all(pipeline_state_t *state)
{
    int result = pthread_cond_broadcast(&state->state_changed);
    if (result != 0) {
        fprintf(stderr, "[pipeline] pthread_cond_broadcast: %s\n", strerror(result));
    }
}

/* Block until the previous layer has finished frame_index.
 * Returns that frame's status as the previous layer left it, or -1 if the
 * pipeline was aborted. */
static int wait_for_previous_layer(pipeline_state_t *state, int layer,
                                   uint32_t frame_index)
{
    int frame_status;
    lock_state(state);
    while (state->layer_done[layer - 1] <= frame_index && !state->aborted) {
        int result = pthread_cond_wait(&state->state_changed, &state->state_lock);
        if (result != 0) {
            fprintf(stderr, "[pipeline] pthread_cond_wait: %s\n", strerror(result));
        }
    }
    frame_status = state->aborted ? -1
                 : state->job->frame_table[frame_index].status;
    unlock_state(state);
    return frame_status;
}

/* Record the result of one layer for one frame (caller holds the lock). */
static void record_layer_result(pipeline_state_t *state, int layer,
                                uint32_t frame_index, frame_status_t status,
                                uint16_t header_bytes_zeroed)
{
    pipeline_job_t *job = state->job;
    frame_desc_t *descriptor = &job->frame_table[frame_index];

    if (status != FRAME_OK) {
        descriptor->status = (uint16_t)status;
        bitmask_set(job->rejected_bitmask, frame_index);
        job->rejected_count++;
        job->rejected_per_layer[layer]++;
    }
    descriptor->headers_len = (uint16_t)(descriptor->headers_len + header_bytes_zeroed);
    job->frames_done_per_layer[layer]++;
    state->layer_done[layer] = frame_index + 1;
}

/* Called by each thread just before it returns. */
static void thread_finished(pipeline_state_t *state)
{
    lock_state(state);
    state->threads_finished++;
    wake_all(state);
    unlock_state(state);
}

static void print_showcase_banner(int layer, uint32_t frame_index,
                                  frame_status_t status)
{
    printf("\n[%s] frame No. %u -> %s\n", layer_thread_names[layer],
           (unsigned)frame_index + 1, frame_status_text((uint16_t)status));
}

/* =========================================================== L2 THREAD == */
static void *layer2_thread(void *argument)
{
    pipeline_state_t *state = argument;
    pipeline_job_t   *job   = state->job;

    for (uint32_t index = 0; index < job->frame_count; index++) {
        frame_desc_t   *descriptor = &job->frame_table[index];
        uint8_t        *frame      = job->frame_blob + descriptor->blob_offset;
        frame_layers_t *layers     = &state->frame_layers[index];
        uint16_t        zeroed     = 0;

        frame_status_t status = layer2_parse(frame, descriptor->captured_len, layers);
        if (status == FRAME_OK) {
            memset(frame, 0, ETH_HEADER_LEN);        /* strip Ethernet header */
            zeroed = ETH_HEADER_LEN;
        }

        lock_state(state);
        if ((int32_t)index == job->showcase_index) {
            print_showcase_banner(LAYER_2, index, status);
            if (layers->ether_type != 0 || status == FRAME_OK) {
                layer2_print(layers);
            }
            printf("  -> zeroed %u header bytes\n", zeroed);
        }
        record_layer_result(state, LAYER_2, index, status, zeroed);
        wake_all(state);                             /* L3 may continue      */
        unlock_state(state);
    }
    thread_finished(state);
    return NULL;
}

/* =========================================================== L3 THREAD == */
static void *layer3_thread(void *argument)
{
    pipeline_state_t *state = argument;
    pipeline_job_t   *job   = state->job;

    for (uint32_t index = 0; index < job->frame_count; index++) {
        int previous_status = wait_for_previous_layer(state, LAYER_3, index);
        if (previous_status < 0) {
            break;                                   /* pipeline aborted     */
        }
        frame_desc_t   *descriptor = &job->frame_table[index];
        uint8_t        *frame      = job->frame_blob + descriptor->blob_offset;
        frame_layers_t *layers     = &state->frame_layers[index];
        frame_status_t  status     = (frame_status_t)previous_status;
        uint16_t        zeroed     = 0;

        if (status == FRAME_OK) {                    /* skip frames L2 rejected */
            status = layer3_parse(frame, descriptor->captured_len,
                                  descriptor->original_len, layers);
            if (status == FRAME_OK) {
                memset(frame + ETH_HEADER_LEN, 0, layers->ip_header_len);
                zeroed = layers->ip_header_len;
            }
        }

        lock_state(state);
        descriptor->l4_protocol = layers->ip_protocol;
        if ((int32_t)index == job->showcase_index && previous_status == FRAME_OK) {
            print_showcase_banner(LAYER_3, index, status);
            layer3_print(layers);
            printf("  -> zeroed %u header bytes\n", zeroed);
        }
        record_layer_result(state, LAYER_3, index,
                            previous_status == FRAME_OK ? status : FRAME_OK, zeroed);
        wake_all(state);                             /* L4 may continue      */
        unlock_state(state);
    }
    thread_finished(state);
    return NULL;
}

/* =========================================================== L4 THREAD == */
static void *layer4_thread(void *argument)
{
    pipeline_state_t *state = argument;
    pipeline_job_t   *job   = state->job;

    for (uint32_t index = 0; index < job->frame_count; index++) {
        int previous_status = wait_for_previous_layer(state, LAYER_4, index);
        if (previous_status < 0) {
            break;
        }
        frame_desc_t   *descriptor = &job->frame_table[index];
        uint8_t        *frame      = job->frame_blob + descriptor->blob_offset;
        frame_layers_t *layers     = &state->frame_layers[index];
        frame_status_t  status     = (frame_status_t)previous_status;
        uint16_t        zeroed     = 0;
        uint16_t        masked     = 0;
        uint32_t        wiped      = 0;

        if (status == FRAME_OK) {                    /* skip frames rejected earlier */
            status = layer4_parse(frame, descriptor->captured_len, layers);
            if (status == FRAME_OK) {
                memset(frame + ETH_HEADER_LEN + layers->ip_header_len, 0,
                       layers->l4_header_len);
                zeroed = layers->l4_header_len;
                masked = payload_sanitize(frame + layers->payload_offset,
                                          layers->payload_len);
            }
        }
        /* Fail closed: a rejected frame (ARP, IPv6, ICMP, bad checksum, ...)
         * was never searched for secrets, so wipe everything after the
         * headers already zeroed. The bitmask still says why it failed.
         * headers_len was last written by L3 under the lock we waited on. */
        if (status != FRAME_OK && descriptor->headers_len < descriptor->captured_len) {
            wiped = descriptor->captured_len - descriptor->headers_len;
            memset(frame + descriptor->headers_len, 0, wiped);
        }

        lock_state(state);
        if (status == FRAME_OK) {
            descriptor->payload_len   = layers->payload_len;
            descriptor->masked_fields = masked;
            job->total_masked_fields += masked;
        }
        if ((int32_t)index == job->showcase_index && previous_status == FRAME_OK) {
            print_showcase_banner(LAYER_4, index, status);
            if (status == FRAME_OK) {
                layer4_print(layers);
                printf("  -> zeroed %u header bytes, masked %u sensitive field(s)\n",
                       zeroed, masked);
            }
        }
        if ((int32_t)index == job->showcase_index && wiped > 0) {
            printf("[%s] frame No. %u rejected -> wiped its other %u bytes "
                   "(nothing unchecked leaves the server)\n",
                   layer_thread_names[LAYER_4], (unsigned)index + 1, wiped);
        }
        record_layer_result(state, LAYER_4, index,
                            previous_status == FRAME_OK ? status : FRAME_OK, zeroed);
        unlock_state(state);
    }
    thread_finished(state);
    return NULL;
}

/* ======================================================== pipeline_run == */
/* pthread_create with a few retries on EAGAIN (temporary lack of resources). */
static int start_thread(pthread_t *thread, void *(*entry)(void *), void *argument,
                        const char *name)
{
    for (int attempt = 1; attempt <= THREAD_CREATE_RETRIES; attempt++) {
        int result = pthread_create(thread, NULL, entry, argument);
        if (result == 0) {
            return 0;
        }
        fprintf(stderr, "[pipeline] creating %s failed (attempt %d): %s\n",
                name, attempt, strerror(result));
        if (result != EAGAIN) {
            break;
        }
        usleep(100 * 1000);
    }
    return -1;
}

int pipeline_run(pipeline_job_t *job)
{
    static void *(*const thread_entries[LAYER_COUNT])(void *) =
        { layer2_thread, layer3_thread, layer4_thread };
    pthread_t layer_threads[LAYER_COUNT];
    pipeline_state_t state;
    int threads_started = 0;
    int result;

    memset(&state, 0, sizeof(state));
    state.job = job;
    memset(job->rejected_bitmask, 0, sizeof(job->rejected_bitmask));
    job->rejected_count = 0;
    job->total_masked_fields = 0;
    memset(job->frames_done_per_layer, 0, sizeof(job->frames_done_per_layer));
    memset(job->rejected_per_layer, 0, sizeof(job->rejected_per_layer));
    for (uint32_t index = 0; index < job->frame_count; index++) {
        job->frame_table[index].status        = FRAME_OK;
        job->frame_table[index].headers_len   = 0;
        job->frame_table[index].payload_len   = 0;
        job->frame_table[index].masked_fields = 0;
        job->frame_table[index].l4_protocol   = 0;
    }

    state.frame_layers = calloc(job->frame_count, sizeof(frame_layers_t));
    if (state.frame_layers == NULL) {
        fprintf(stderr, "[pipeline] out of memory for %u frames\n", job->frame_count);
        return -1;
    }
    if ((result = pthread_mutex_init(&state.state_lock, NULL)) != 0) {
        fprintf(stderr, "[pipeline] pthread_mutex_init: %s\n", strerror(result));
        free(state.frame_layers);
        return -1;
    }
    if ((result = pthread_cond_init(&state.state_changed, NULL)) != 0) {
        fprintf(stderr, "[pipeline] pthread_cond_init: %s\n", strerror(result));
        pthread_mutex_destroy(&state.state_lock);
        free(state.frame_layers);
        return -1;
    }

    /* --- start one thread per layer --- */
    for (int layer = 0; layer < LAYER_COUNT; layer++) {
        if (start_thread(&layer_threads[layer], thread_entries[layer], &state,
                         layer_thread_names[layer]) != 0) {
            lock_state(&state);
            state.aborted = 1;                       /* release waiting threads */
            wake_all(&state);
            unlock_state(&state);
            break;
        }
        threads_started++;
    }

    /* --- wait (condition variable) until every started thread is done --- */
    lock_state(&state);
    while (state.threads_finished < (uint32_t)threads_started) {
        result = pthread_cond_wait(&state.state_changed, &state.state_lock);
        if (result != 0) {
            fprintf(stderr, "[pipeline] pthread_cond_wait: %s\n", strerror(result));
        }
    }
    unlock_state(&state);

    for (int layer = 0; layer < threads_started; layer++) {
        result = pthread_join(layer_threads[layer], NULL);
        if (result != 0) {
            fprintf(stderr, "[pipeline] pthread_join(%s): %s\n",
                    layer_thread_names[layer], strerror(result));
        }
    }

    pthread_cond_destroy(&state.state_changed);
    pthread_mutex_destroy(&state.state_lock);
    free(state.frame_layers);
    return (threads_started == LAYER_COUNT) ? 0 : -1;
}

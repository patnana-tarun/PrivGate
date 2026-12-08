/*
 * layer_pipeline.h
 * ----------------------------------------------------------------------------
 * The server's processing core: three threads, one per protocol layer,
 * working through the same batch of frames as a pipeline.
 *
 *   L2 thread : Ethernet  - validate, zero the 14-byte header ------+
 *   L3 thread : IPv4      - waits for L2, verify checksum, zero     |  frame i
 *   L4 thread : TCP/UDP   - waits for L3, zero header, mask payload +
 *
 * A frame rejected at any layer is wiped after its zeroed headers (fail
 * closed): its data was never searched for secrets, so none of it is
 * returned.
 *
 * While L4 works on frame i, L3 can already be on frame i+1 and L2 on i+2.
 * A mutex protects the shared progress counters, the rejected bitmask and
 * the per-frame status; a condition variable lets each thread wait for the
 * previous layer and lets the caller wait until all three have finished.
 *
 * POSIX threads only (no QNX-specific calls), so it can be tested on Linux.
 * ----------------------------------------------------------------------------
 */
#ifndef LAYER_PIPELINE_H
#define LAYER_PIPELINE_H

#include <stdint.h>
#include "../../common/pkt_common.h"

typedef struct {
    /* --- input, owned by the caller --- */
    frame_desc_t *frame_table;        /* status fields are filled in        */
    uint8_t      *frame_blob;         /* headers zeroed, payloads masked    */
    uint32_t      frame_count;
    int32_t       showcase_index;     /* frame to log layer by layer, or -1 */

    /* --- output --- */
    uint8_t       rejected_bitmask[BITMASK_BYTES];
    uint32_t      rejected_count;
    uint32_t      total_masked_fields;
    uint32_t      frames_done_per_layer[3];   /* [0]=L2, [1]=L3, [2]=L4     */
    uint32_t      rejected_per_layer[3];
} pipeline_job_t;

/* Run the three layer threads over the whole batch and wait for them.
 * Returns 0 on success, -1 if the threads could not be started. */
int pipeline_run(pipeline_job_t *job);

#endif /* LAYER_PIPELINE_H */

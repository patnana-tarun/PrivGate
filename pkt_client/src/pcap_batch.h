/*
 * pcap_batch.h
 * ----------------------------------------------------------------------------
 * Client-side helper: turns a Wireshark capture (.pcap) into a frame batch
 * ready to be sent to the server as a 3-part IOV, and writes processed
 * batches back to .pcap so they can be inspected in Wireshark.
 *
 * Pure C, no QNX-specific calls, so it can be unit-tested on any host.
 * ----------------------------------------------------------------------------
 */
#ifndef PCAP_BATCH_H
#define PCAP_BATCH_H

#include <stdint.h>
#include "../../common/pkt_common.h"

typedef struct {
    frame_desc_t *frame_table;        /* MAX_FRAMES entries  -> iov[1]        */
    uint8_t      *frame_blob;         /* MAX_BATCH_BYTES     -> iov[2]        */
    uint16_t      frame_count;        /* frames in this batch                 */
    uint32_t      blob_bytes;         /* bytes of blob to send (incl. pads)   */
    uint32_t      frame_bytes;        /* sum of captured_len (real payload)   */
    uint16_t      source_frame_count; /* distinct frames read from the file   */
    uint32_t      repeat_passes;      /* times the capture was replayed       */
    int           source_was_cut;     /* 1 if the file had more than fits     */
    int           timestamps_in_ns;   /* 1 = ts_frac is nanoseconds           */
} frame_batch_t;

/* Load a classic pcap file. Repeats the capture if needed so the batch holds
 * at least MIN_PAYLOAD_BYTES. Returns 0 on success, -1 on error (message
 * already printed to stderr). */
int  batch_load_from_pcap(const char *pcap_path, frame_batch_t *batch);

/* Deep copy (used to keep the original frames for before/after output). */
int  batch_clone(const frame_batch_t *source, frame_batch_t *copy);

/* Deliberately corrupt the IPv4 header checksum of up to fault_count frames,
 * spread evenly through the batch. Indices are written to injected_indices
 * (array of at least fault_count). Returns the number actually corrupted. */
unsigned batch_inject_faults(frame_batch_t *batch, unsigned fault_count,
                             uint16_t *injected_indices);

/* Break one valid packet of the capture for each of the 7 reject reasons
 * (too short, not IPv4, bad IP header, bad IP checksum, bad IP length, L4
 * not TCP/UDP, bad L4 header), so every layer has something to reject.
 * skip_index = the packet shown in full (left alone). Writes the frame
 * indices and reasons (frame_status_t) to arrays of at least 7 entries.
 * Returns how many packets were broken (fewer if the capture is small). */
unsigned batch_inject_every_reason(frame_batch_t *batch, int32_t skip_index,
                                   uint16_t *injected_indices, uint16_t *injected_reasons);

/* Copy the original L2-L4 headers back over a sanitized batch (every frame,
 * using the headers_len the server reported). Produces a capture Wireshark can fully decode, showing the
 * masked payloads. Both batches must share the same layout. */
void batch_restore_headers(frame_batch_t *sanitized,
                           const frame_batch_t *original);

/* Write the batch as a classic pcap. Returns 0 on success, -1 on error. */
int  batch_write_pcap(const frame_batch_t *batch, const char *pcap_path);

void batch_print_summary(const frame_batch_t *batch);
void batch_free(frame_batch_t *batch);

#endif /* PCAP_BATCH_H */

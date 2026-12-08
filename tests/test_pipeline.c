/*
 * test_pipeline.c
 * ----------------------------------------------------------------------------
 * Host-side (Linux) test of the server's 3-thread layer pipeline, WITHOUT
 * QNX message passing. Lets you check the packet logic on the laptop
 * before the Raspberry Pi is available.
 *
 *   make host-test
 *   ./build/test_pipeline tests/sample.pcap [packet_no] [fault_count]
 *
 * Writes /tmp/test_stripped.pcap and /tmp/test_masked.pcap.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../pkt_client/src/pcap_batch.h"
#include "../pkt_server/src/layer_pipeline.h"
#include "../common/pkt_layers.h"

int main(int argc, char *argv[])
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s input.pcap [packet_no] [fault_count]\n", argv[0]);
        return EXIT_FAILURE;
    }
    int32_t  showcase_index = (argc > 2) ? atoi(argv[2]) - 1 : -1;
    unsigned fault_count    = (argc > 3) ? (unsigned)atoi(argv[3]) : 0;

    frame_batch_t batch, original;
    if (batch_load_from_pcap(argv[1], &batch) != 0) {
        return EXIT_FAILURE;
    }
    batch_print_summary(&batch);

    uint16_t injected[64];
    if (fault_count > 64) {
        fault_count = 64;
    }
    unsigned injected_count = batch_inject_faults(&batch, fault_count, injected);
    printf("[test] injected %u IP checksum fault(s)\n", injected_count);

    if (batch_clone(&batch, &original) != 0) {
        batch_free(&batch);
        return EXIT_FAILURE;
    }

    pipeline_job_t *job = calloc(1, sizeof(*job));
    if (job == NULL) {
        return EXIT_FAILURE;
    }
    job->frame_table    = batch.frame_table;
    job->frame_blob     = batch.frame_blob;
    job->frame_count    = batch.frame_count;
    job->showcase_index = showcase_index;

    if (pipeline_run(job) != 0) {
        fprintf(stderr, "[test] pipeline failed\n");
        return EXIT_FAILURE;
    }

    printf("\n[test] frames: %u  rejected: %u  masked fields: %u\n",
           batch.frame_count, job->rejected_count, job->total_masked_fields);
    printf("[test] rejected by layer  L2:%u  L3:%u  L4:%u\n",
           job->rejected_per_layer[0], job->rejected_per_layer[1],
           job->rejected_per_layer[2]);

    /* Consistency checks */
    int failures = 0;
    for (uint32_t index = 0; index < batch.frame_count; index++) {
        const frame_desc_t *descriptor = &batch.frame_table[index];
        int bit_set = bitmask_test(job->rejected_bitmask, index);
        if (bit_set != (descriptor->status != FRAME_OK)) {
            printf("[test] FAIL frame %u: bitmask/status mismatch\n", index);
            failures++;
        }
        const uint8_t *frame = batch.frame_blob + descriptor->blob_offset;
        for (uint32_t byte = 0; byte < descriptor->headers_len; byte++) {
            if (frame[byte] != 0) {
                printf("[test] FAIL frame %u: header byte %u not zeroed\n", index, byte);
                failures++;
                break;
            }
        }
        if (descriptor->status != FRAME_OK) {
            for (uint32_t byte = descriptor->headers_len; byte < descriptor->captured_len; byte++) {
                if (frame[byte] != 0) {
                    printf("[test] FAIL frame %u: rejected but byte %u not wiped\n", index, byte);
                    failures++;
                    break;
                }
            }
        }
        if (descriptor->status == FRAME_OK && descriptor->headers_len < 42) {
            printf("[test] FAIL frame %u: OK but only %u header bytes zeroed\n",
                   index, descriptor->headers_len);
            failures++;
        }
    }
    for (unsigned fault = 0; fault < injected_count; fault++) {
        if (batch.frame_table[injected[fault]].status != FRAME_ERR_IP_CHECKSUM) {
            printf("[test] FAIL injected frame %u not rejected as checksum error\n",
                   injected[fault]);
            failures++;
        }
    }

    if (batch_write_pcap(&batch, "/tmp/test_stripped.pcap") != 0) {
        failures++;
    }
    batch_restore_headers(&batch, &original);
    if (batch_write_pcap(&batch, "/tmp/test_masked.pcap") != 0) {
        failures++;
    }

    printf("[test] %s\n", failures == 0 ? "ALL CHECKS PASSED" : "SOME CHECKS FAILED");
    free(job);
    batch_free(&original);
    batch_free(&batch);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

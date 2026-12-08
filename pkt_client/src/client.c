/*
 * client.c  -  pkt_client
 * ----------------------------------------------------------------------------
 * QNX client of the "Network Packet Header Stripper & Payload Sanitizer".
 *
 * Usage:   ./pkt_client <capture.pcap> [packet_no] [fault_count | all]
 *            packet_no    Wireshark "No." of the packet to show in full
 *                         (default 1)
 *            fault_count  corrupt the IPv4 checksum of N frames to show
 *                         that the server detects bad frames (default 0)
 *            all          break one packet of the capture for each of the 7
 *                         reject reasons (L2, L3 and L4)
 *
 * Steps:
 *  1. Load the Wireshark capture into a batch of >= 64 KB (pcap_batch.c).
 *  2. name_open("pkt_sanitizer"), retrying for at most 10 seconds.
 *  3. Create a private channel + pulse event, MsgRegisterEvent() it.
 *  4. MsgSendv() a 3-part IOV: header + frame table + frame bytes.
 *     The server replies at once with a job id.
 *  5. Wait (max 30 s) for the server's completion pulse  <- asynchronous.
 *  6. MsgSendv() FETCH; the reply arrives straight into a 3-part IOV.
 *  7. Print the chosen packet: input bytes, the 3 decoded layers, output.
 *     Print a per-packet summary and write two captures for Wireshark,
 *     in the same folder as the input capture.
 *  8. Map the server's statistics from shared memory and print them
 *     (read directly from memory - no message to the server).
 *
 * Build:  qcc -Vgcc_ntoaarch64le -Wall -o pkt_client client.c \
 *             pcap_batch.c ../../common/pkt_layers.c
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <sys/neutrino.h>
#include <sys/dispatch.h>
#include "../../common/pkt_common.h"
#include "../../common/pkt_layers.h"
#include "../../common/pkt_stats.h"
#include "pcap_batch.h"

#define RESULT_WAIT_TIMEOUT_SEC  30
#define SEND_RETRIES             3
#define SUMMARY_MAX_LINES        40
#define SHOWCASE_MAX_BYTES       512
#define OUTPUT_STRIPPED_PCAP     "output_stripped.pcap"
#define OUTPUT_MASKED_PCAP       "output_masked.pcap"

/* Everything the client owns, so cleanup can happen in one place. */
typedef struct {
    int             server_coid;      /* from name_open()                   */
    int             pulse_chid;       /* our channel for the done pulse     */
    int             pulse_coid;       /* connection to our own channel      */
    int             event_registered;
    struct sigevent done_event;
} client_connection_t;

/* -------------------------------------------------------------- helpers -- */
static double seconds_since(const struct timespec *start)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
        return 0.0;
    }
    return (double)(now.tv_sec - start->tv_sec) +
           (double)(now.tv_nsec - start->tv_nsec) / 1e9;
}

static void sleep_milliseconds(long milliseconds)
{
    struct timespec pause = { milliseconds / 1000, (milliseconds % 1000) * 1000000L };
    while (nanosleep(&pause, &pause) == -1 && errno == EINTR) {
        /* interrupted by a signal: sleep for the remaining time */
    }
}

/* The output captures go in the same folder as the input capture, so they
 * do not depend on the working directory (Momentics may start us in "/"). */
static void output_path_next_to(const char *capture_path, const char *file_name,
                                char *out, size_t out_size)
{
    const char *slash = strrchr(capture_path, '/');
    if (slash == NULL) {
        snprintf(out, out_size, "%s", file_name);
    } else {
        snprintf(out, out_size, "%.*s/%s", (int)(slash - capture_path),
                 capture_path, file_name);
    }
}

/* Requirement 7: wait for the server, give up after 10 seconds. */
static int connect_to_server(void)
{
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) == -1) {
        perror("[client] clock_gettime");
        return -1;
    }
    for (int attempt = 1; ; attempt++) {
        int server_coid = name_open(SERVER_NAME, 0);       /* requirement 9 */
        if (server_coid != -1) {
            printf("[client] connected to \"%s\" (attempt %d)\n", SERVER_NAME, attempt);
            return server_coid;
        }
        int open_error = errno;
        double elapsed = seconds_since(&start);
        if (elapsed >= CONNECT_TIMEOUT_SEC) {
            fprintf(stderr, "[client] ERROR: cannot connect to server \"%s\" "
                    "after %d s (%s). Is pkt_server running?\n",
                    SERVER_NAME, CONNECT_TIMEOUT_SEC, strerror(open_error));
            return -1;
        }
        printf("[client] server not available yet (%s), retrying... %.1f s / %d s\n",
               strerror(open_error), elapsed, CONNECT_TIMEOUT_SEC);
        sleep_milliseconds(CONNECT_RETRY_INTERVAL_MS);
    }
}

/* Create our own channel and a pulse event the server may fire on it. */
static int setup_done_event(client_connection_t *connection)
{
    connection->pulse_chid = ChannelCreate(_NTO_CHF_PRIVATE);
    if (connection->pulse_chid == -1) {
        perror("[client] ChannelCreate");
        return -1;
    }
    connection->pulse_coid = ConnectAttach(0, 0, connection->pulse_chid,
                                           _NTO_SIDE_CHANNEL, 0);
    if (connection->pulse_coid == -1) {
        perror("[client] ConnectAttach");
        return -1;
    }
    SIGEV_PULSE_INIT(&connection->done_event, connection->pulse_coid,
                     SIGEV_PULSE_PRIO_INHERIT, PULSE_CODE_JOB_DONE, 0);
    /* Let the server put job id + rejected count in the pulse value. */
    SIGEV_MAKE_UPDATEABLE(&connection->done_event);
    /* Only this server may deliver the event. */
    if (MsgRegisterEvent(&connection->done_event, connection->server_coid) == -1) {
        perror("[client] MsgRegisterEvent");
        return -1;
    }
    connection->event_registered = 1;
    return 0;
}

static void close_connection(client_connection_t *connection)
{
    if (connection->event_registered &&
        MsgUnregisterEvent(&connection->done_event) == -1) {
        perror("[client] MsgUnregisterEvent");
    }
    if (connection->server_coid != -1 && name_close(connection->server_coid) == -1) {
        perror("[client] name_close");
    }
    if (connection->pulse_coid != -1 && ConnectDetach(connection->pulse_coid) == -1) {
        perror("[client] ConnectDetach");
    }
    if (connection->pulse_chid != -1 && ChannelDestroy(connection->pulse_chid) == -1) {
        perror("[client] ChannelDestroy");
    }
}

/* MsgSendv with a retry when a signal interrupts the call. */
static long send_with_retry(int coid, const iov_t *send_iov, size_t send_parts,
                            const iov_t *reply_iov, size_t reply_parts,
                            const char *what)
{
    for (int attempt = 1; attempt <= SEND_RETRIES; attempt++) {
        long status = MsgSendv(coid, send_iov, send_parts, reply_iov, reply_parts);
        if (status != -1) {
            return status;
        }
        fprintf(stderr, "[client] MsgSendv(%s) attempt %d failed: %s\n",
                what, attempt, strerror(errno));
        if (errno != EINTR && errno != EAGAIN) {
            break;                    /* server rejected the request          */
        }
    }
    return -1;
}

/* Wait for the server's completion pulse. Returns 0 and fills the values,
 * or -1 on timeout / error. */
static int wait_for_done_pulse(const client_connection_t *connection,
                               uint32_t expected_job_id, uint16_t *rejected_count)
{
    struct _pulse pulse;
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) == -1) {
        perror("[client] clock_gettime");
        return -1;
    }
    printf("[client] waiting for the server's completion pulse "
           "(asynchronous, max %d s)...\n", RESULT_WAIT_TIMEOUT_SEC);

    for (;;) {
        double remaining = RESULT_WAIT_TIMEOUT_SEC - seconds_since(&start);
        if (remaining <= 0) {
            fprintf(stderr, "[client] ERROR: no completion pulse within %d s\n",
                    RESULT_WAIT_TIMEOUT_SEC);
            return -1;
        }
        uint64_t timeout_ns = (uint64_t)(remaining * 1e9);
        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL,
                         &timeout_ns, NULL) == -1) {
            perror("[client] TimerTimeout");
            return -1;
        }
        if (MsgReceivePulse(connection->pulse_chid, &pulse, sizeof(pulse), NULL) == -1) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ETIMEDOUT) {
                fprintf(stderr, "[client] ERROR: no completion pulse within %d s\n",
                        RESULT_WAIT_TIMEOUT_SEC);
            } else {
                perror("[client] MsgReceivePulse");
            }
            return -1;
        }
        if (pulse.code != PULSE_CODE_JOB_DONE) {
            continue;                 /* not our pulse, keep waiting          */
        }
        uint16_t pulse_job_id = PULSE_VALUE_JOB_ID(pulse.value.sival_int);
        if (pulse_job_id != (uint16_t)expected_job_id) {
            fprintf(stderr, "[client] pulse for job %u ignored (waiting for %u)\n",
                    pulse_job_id, (unsigned)expected_job_id);
            continue;
        }
        *rejected_count = PULSE_VALUE_REJECTED(pulse.value.sival_int);
        printf("[client] pulse received: job %u done, %u frame(s) rejected\n",
               pulse_job_id, *rejected_count);
        return 0;
    }
}

/* ---------------------------------------------------------- reporting -- */
static void print_showcase(const frame_batch_t *original,
                           const frame_batch_t *processed, uint32_t index)
{
    const frame_desc_t *descriptor = &processed->frame_table[index];
    const uint8_t *input_frame  = original->frame_blob + descriptor->blob_offset;
    const uint8_t *output_frame = processed->frame_blob + descriptor->blob_offset;
    frame_layers_t layers;

    printf("\n=================== PACKET No. %u : INPUT ===================\n",
           (unsigned)index + 1);
    printf("Raw bytes as captured (%u bytes):\n", (unsigned)descriptor->captured_len);
    hex_dump(input_frame, descriptor->captured_len, SHOWCASE_MAX_BYTES);

    printf("\nDecoded layers (compare with Wireshark \"Packet Details\"):\n");
    frame_status_t status = layer2_parse(input_frame, descriptor->captured_len, &layers);
    layer2_print(&layers);
    if (status == FRAME_OK) {
        status = layer3_parse(input_frame, descriptor->captured_len,
                              descriptor->original_len, &layers);
        layer3_print(&layers);
    }
    if (status == FRAME_OK) {
        status = layer4_parse(input_frame, descriptor->captured_len, &layers);
        if (status == FRAME_OK) {
            layer4_print(&layers);
        }
    }
    printf("Payload before sanitizing:\n");
    if (descriptor->status != FRAME_OK) {
        printf("  (not shown: the server rejected this packet - %s)\n",
               frame_status_text(descriptor->status));
    } else if (layers.payload_len == 0) {
        printf("  (none: this packet carries no data, e.g. a TCP ACK. Pick a packet\n"
               "   with data, e.g. the No. of the POST line in Wireshark)\n");
    } else {
        payload_print_text(input_frame + layers.payload_offset,
                           layers.payload_len, SHOWCASE_MAX_BYTES);
    }

    printf("\n=================== PACKET No. %u : OUTPUT ==================\n",
           (unsigned)index + 1);
    printf("Server result     : %s\n", frame_status_text(descriptor->status));
    printf("Header bytes zeroed: %u (Ethernet 14 + IPv4 + TCP/UDP)\n",
           descriptor->headers_len);
    if (descriptor->status == FRAME_OK) {
        printf("Payload           : %u bytes, %u sensitive field(s) masked\n",
               (unsigned)descriptor->payload_len, descriptor->masked_fields);
    }
    printf("Bytes returned by the server (stripped headers are 00):\n");
    hex_dump(output_frame, descriptor->captured_len, SHOWCASE_MAX_BYTES);
    printf("Payload after sanitizing:\n");
    if (descriptor->status != FRAME_OK) {
        printf("  (wiped: every byte after the headers is 00 because the packet "
               "was rejected)\n");
    } else if (descriptor->payload_len == 0) {
        printf("  (none: no data in this packet)\n");
    } else {
        payload_print_text(output_frame + descriptor->headers_len,
                           descriptor->payload_len, SHOWCASE_MAX_BYTES);
    }
}

static void print_summary(const frame_batch_t *original, const frame_batch_t *processed,
                          const result_hdr_t *result)
{
    unsigned status_counts[FRAME_STATUS_COUNT] = { 0 };
    uint32_t lines = processed->source_frame_count;
    if (lines > SUMMARY_MAX_LINES) {
        lines = SUMMARY_MAX_LINES;
    }

    printf("\n========================= SUMMARY ==========================\n");
    printf("%-5s %-5s %-43s %-16s %4s %6s %4s\n",
           "No.", "Proto", "Source -> Destination", "Status", "Hdr", "Data", "Mask");
    for (uint32_t index = 0; index < lines; index++) {
        const frame_desc_t *descriptor = &processed->frame_table[index];
        const uint8_t *input_frame = original->frame_blob + descriptor->blob_offset;
        frame_layers_t layers;
        char endpoints[64] = "-";

        frame_status_t parse_status = frame_parse_all(input_frame, descriptor->captured_len,
                                                      descriptor->original_len, &layers);
        if (layers.ether_type == ETHERTYPE_IPV4 && layers.ip_version == 4) {
            snprintf(endpoints, sizeof(endpoints), "%u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
                     layers.src_ip[0], layers.src_ip[1], layers.src_ip[2],
                     layers.src_ip[3], layers.src_port, layers.dst_ip[0],
                     layers.dst_ip[1], layers.dst_ip[2], layers.dst_ip[3],
                     layers.dst_port);
        }
        (void)parse_status;           /* the server's verdict is what we show */
        printf("%-5u %-5s %-43s %-16s %4u %6u %4u\n", (unsigned)index + 1,
               frame_protocol_name(&layers), endpoints,
               frame_status_text(descriptor->status), descriptor->headers_len,
               (unsigned)descriptor->payload_len, descriptor->masked_fields);
    }
    if (processed->source_frame_count > lines) {
        printf("... %u more packets not listed\n",
               (unsigned)(processed->source_frame_count - lines));
    }

    for (uint32_t index = 0; index < processed->frame_count; index++) {
        uint16_t status = processed->frame_table[index].status;
        if (status < FRAME_STATUS_COUNT) {
            status_counts[status]++;
        }
    }
    printf("\nWhole batch sent (%u frames incl. %u replayed to reach 64 KB):\n",
           processed->frame_count,
           (unsigned)(processed->frame_count - processed->source_frame_count));
    printf("  accepted and sanitized : %u\n", status_counts[FRAME_OK]);
    printf("  rejected (bitmask)     : %u\n", result->rejected_count);
    for (int status = 1; status < FRAME_STATUS_COUNT; status++) {
        if (status_counts[status] > 0) {
            printf("      %-18s : %u\n", frame_status_text((uint16_t)status),
                   status_counts[status]);
        }
    }
    printf("  sensitive fields masked: %u\n", result->total_masked_fields);
    printf("  server worker threads  : %u (one per layer)\n", result->worker_thread_count);
}

/* The packets of the input file that the server rejected: their No. in
 * the file (Wireshark's No. column) and the reason. */
static void print_rejected_list(const frame_batch_t *processed, const result_hdr_t *result)
{
    printf("\nRejected packets of the input file:\n");
    printf("%-6s %s\n", "No.", "Reason");
    unsigned rejected = 0;
    for (uint32_t index = 0; index < processed->source_frame_count; index++) {
        if (bitmask_test(result->rejected_bitmask, index)) {
            printf("%-6u %s\n", (unsigned)index + 1,
                   frame_status_text(processed->frame_table[index].status));
            rejected++;
        }
    }
    if (rejected == 0) {
        printf("none\n");
    }
}

/* Step 8: read the server's statistics straight from shared memory. */
static void print_shared_stats(void)
{
    server_stats_t *shared = stats_open();
    if (shared == NULL) {
        printf("\n[client] server statistics not available (shm_open %s: %s)\n",
               STATS_SHM_NAME, strerror(errno));
        return;
    }
    server_stats_t snapshot;
    int snapshot_ok = stats_snapshot(shared, &snapshot) == 0;
    stats_close(shared);
    if (!snapshot_ok) {
        return;
    }

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    printf("\nServer statistics, read from shared memory \"%s\" (no message sent):\n",
           STATS_SHM_NAME);
    printf("  server pid / state     : %d / %s, up %llu s\n", (int)snapshot.server_pid,
           stats_state_text(snapshot.state),
           (unsigned long long)((uint64_t)now.tv_sec - snapshot.started_sec));
    printf("  jobs done (all clients): %llu\n", (unsigned long long)snapshot.jobs_done);
    printf("  frames processed       : %llu (%llu bytes)\n",
           (unsigned long long)snapshot.frames_total,
           (unsigned long long)snapshot.bytes_total);
    printf("  rejected  L2/L3/L4     : %llu / %llu / %llu\n",
           (unsigned long long)snapshot.rejected_per_layer[0],
           (unsigned long long)snapshot.rejected_per_layer[1],
           (unsigned long long)snapshot.rejected_per_layer[2]);
    printf("  fields masked          : %llu\n", (unsigned long long)snapshot.masked_total);
    printf("  last job               : job %u, %u frames in %.2f ms\n",
           snapshot.last_job_id, snapshot.last_job_frames,
           snapshot.last_job_usec / 1000.0);
}

/* ================================================================ main == */
int main(int argc, char *argv[])
{
    /* Print line by line, also into a pipe or the Momentics console, so
     * stdout lines stay in order with the stderr lines. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: %s <capture.pcap> [packet_no] [fault_count | all]\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *capture_path   = argv[1];
    long        showcase_no    = (argc > 2) ? strtol(argv[2], NULL, 10) : 1;
    long        fault_count    = (argc > 3) ? strtol(argv[3], NULL, 10) : 0;
    int         every_reason   = (argc > 3) && strcmp(argv[3], "all") == 0;
    int         exit_code      = EXIT_FAILURE;

    client_connection_t connection = { .server_coid = -1, .pulse_chid = -1,
                                       .pulse_coid = -1, .event_registered = 0 };
    frame_batch_t batch, original;
    memset(&original, 0, sizeof(original));

    /* ---- 1. load the capture ---- */
    if (batch_load_from_pcap(capture_path, &batch) != 0) {
        return EXIT_FAILURE;
    }
    batch_print_summary(&batch);
    if (showcase_no < 1 || showcase_no > batch.source_frame_count) {
        fprintf(stderr, "[client] packet_no must be 1..%u for this capture\n",
                batch.source_frame_count);
        batch_free(&batch);
        return EXIT_FAILURE;
    }
    if (every_reason) {
        uint16_t injected[FRAME_STATUS_COUNT], reasons[FRAME_STATUS_COUNT];
        unsigned injected_count = batch_inject_every_reason(&batch, (int32_t)(showcase_no - 1),
                                                            injected, reasons);
        printf("[client] fault injection: one packet per reject reason:\n");
        for (unsigned fault = 0; fault < injected_count; fault++) {
            printf("[client]   No. %-5u -> %s\n", injected[fault] + 1u,
                   frame_status_text(reasons[fault]));
        }
    } else if (fault_count > 0) {
        uint16_t injected[64];
        unsigned injected_count = batch_inject_faults(&batch,
                                     fault_count > 64 ? 64u : (unsigned)fault_count,
                                     injected);
        printf("[client] fault injection: IPv4 checksum corrupted in %u frame(s):",
               injected_count);
        for (unsigned fault = 0; fault < injected_count; fault++) {
            printf(" %u", injected[fault] + 1u);
        }
        printf("\n");
    }
    if (batch_clone(&batch, &original) != 0) {         /* keep the input */
        goto cleanup;
    }

    /* ---- 2. connect (10 s timeout) and 3. register the done event ---- */
    connection.server_coid = connect_to_server();
    if (connection.server_coid == -1 || setup_done_event(&connection) != 0) {
        goto cleanup;
    }

    /* ---- 4. SUBMIT: 3-part IOV, >= 64 KB ---- */
    submit_msg_t submit_msg;
    memset(&submit_msg, 0, sizeof(submit_msg));
    submit_msg.type           = MSG_SUBMIT_FRAMES;
    submit_msg.frame_count    = batch.frame_count;
    submit_msg.blob_bytes     = batch.blob_bytes;
    submit_msg.showcase_index = (int32_t)(showcase_no - 1);
    submit_msg.done_event     = connection.done_event;

    iov_t submit_iov[3], submit_reply_iov[1];
    submit_reply_t submit_reply;
    SETIOV(&submit_iov[0], &submit_msg, sizeof(submit_msg));
    SETIOV(&submit_iov[1], batch.frame_table, batch.frame_count * sizeof(frame_desc_t));
    SETIOV(&submit_iov[2], batch.frame_blob, batch.blob_bytes);
    SETIOV(&submit_reply_iov[0], &submit_reply, sizeof(submit_reply));

    printf("[client] sending %u frames (%u bytes payload) to the server via IOV\n",
           batch.frame_count, batch.blob_bytes);
    if (send_with_retry(connection.server_coid, submit_iov, 3,
                        submit_reply_iov, 1, "SUBMIT") == -1) {
        goto cleanup;
    }
    if (submit_reply.status != EOK) {
        fprintf(stderr, "[client] server refused the job: %s\n",
                strerror(submit_reply.status));
        goto cleanup;
    }
    printf("[client] server accepted job %u; client is free while it works\n",
           (unsigned)submit_reply.job_id);

    /* ---- 5. wait for the asynchronous completion pulse ---- */
    uint16_t pulse_rejected = 0;
    if (wait_for_done_pulse(&connection, submit_reply.job_id, &pulse_rejected) != 0) {
        goto cleanup;
    }

    /* ---- 6. FETCH: result arrives in a 3-part IOV ---- */
    fetch_msg_t fetch_msg = { .type = MSG_FETCH_RESULT, .reserved = 0,
                              .job_id = submit_reply.job_id };
    result_hdr_t result;
    iov_t fetch_iov[1], result_iov[3];
    SETIOV(&fetch_iov[0], &fetch_msg, sizeof(fetch_msg));
    SETIOV(&result_iov[0], &result, sizeof(result));
    SETIOV(&result_iov[1], batch.frame_table, batch.frame_count * sizeof(frame_desc_t));
    SETIOV(&result_iov[2], batch.frame_blob, batch.blob_bytes);

    if (send_with_retry(connection.server_coid, fetch_iov, 1,
                        result_iov, 3, "FETCH") == -1) {
        goto cleanup;
    }
    if (result.status != EOK || result.frame_count != batch.frame_count ||
        result.blob_bytes != batch.blob_bytes) {
        fprintf(stderr, "[client] result does not match the job that was sent\n");
        goto cleanup;
    }
    if (result.rejected_count != pulse_rejected) {
        fprintf(stderr, "[client] warning: pulse said %u rejected, result says %u\n",
                pulse_rejected, result.rejected_count);
    }

    /* ---- 7. show the results ---- */
    print_showcase(&original, &batch, (uint32_t)(showcase_no - 1));
    print_summary(&original, &batch, &result);
    print_rejected_list(&batch, &result);

    char stripped_path[PATH_MAX], masked_path[PATH_MAX];
    output_path_next_to(capture_path, OUTPUT_STRIPPED_PCAP, stripped_path, sizeof(stripped_path));
    output_path_next_to(capture_path, OUTPUT_MASKED_PCAP, masked_path, sizeof(masked_path));

    if (batch_write_pcap(&batch, stripped_path) == 0) {
        printf("\n[client] wrote %s (headers zeroed, as returned)\n", stripped_path);
    }
    batch_restore_headers(&batch, &original);
    if (batch_write_pcap(&batch, masked_path) == 0) {
        printf("[client] wrote %s (original headers + masked payloads, "
               "open in Wireshark)\n", masked_path);
    }
    print_shared_stats();
    exit_code = EXIT_SUCCESS;

cleanup:
    close_connection(&connection);
    batch_free(&original);
    batch_free(&batch);
    return exit_code;
}

/*
 * pcap_batch.c
 * ----------------------------------------------------------------------------
 * Implementation of the client's capture loader / writer. See pcap_batch.h.
 *
 * Classic pcap file format (what Wireshark writes with "Save As ... pcap"):
 *   global header (24 bytes)
 *   repeated: record header (16 bytes) + captured frame bytes
 *
 * The magic number tells us the byte order of the file and whether the
 * timestamp fraction is micro- or nanoseconds. pcapng (Wireshark's default
 * format) is NOT supported and is reported with a hint on how to convert.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "pcap_batch.h"
#include "../../common/pkt_layers.h"

/* ----------------------------------------------------- pcap definitions -- */
#define PCAP_MAGIC_USEC        0xA1B2C3D4u
#define PCAP_MAGIC_NSEC        0xA1B23C4Du
#define PCAP_MAGIC_USEC_SWAP   0xD4C3B2A1u
#define PCAP_MAGIC_NSEC_SWAP   0x4D3CB2A1u
#define PCAPNG_MAGIC           0x0A0D0D0Au

#define LINKTYPE_ETHERNET      1u
#define LINKTYPE_LINUX_SLL     113u   /* Wireshark "any" interface on Linux   */
#define LINKTYPE_LINUX_SLL2    276u
#define PCAP_MAX_RECORD_BYTES  262144u /* largest snaplen Wireshark writes  */

#define IPV4_CHECKSUM_OFFSET   10u    /* inside the IPv4 header               */

typedef struct {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  timezone_offset;
    uint32_t timestamp_accuracy;
    uint32_t snapshot_length;
    uint32_t link_type;
} pcap_global_header_t;               /* 24 bytes, no padding                 */

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_frac;
    uint32_t captured_len;
    uint32_t original_len;
} pcap_record_header_t;               /* 16 bytes                             */

/* ------------------------------------------------------------- helpers -- */
static uint32_t swap_u32(uint32_t value)
{
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8)  | ((value & 0xFF000000u) >> 24);
}

static uint16_t swap_u16(uint16_t value)
{
    return (uint16_t)((value << 8) | (value >> 8));
}

static uint32_t align_up(uint32_t value, uint32_t alignment)
{
    return (value + alignment - 1u) & ~(alignment - 1u);
}

/* Read a big-endian (network order) 16-bit value byte by byte. Avoids
 * unaligned access, which matters on the Raspberry Pi (ARM). */
static uint16_t read_be16(const uint8_t *bytes)
{
    return (uint16_t)((bytes[0] << 8) | bytes[1]);
}

/* Append one frame to the batch. Returns 0, or -1 if the batch is full. */
static int batch_append_frame(frame_batch_t *batch, const uint8_t *frame_data,
                              uint32_t captured_len, uint32_t original_len,
                              uint32_t ts_sec, uint32_t ts_frac, uint8_t flags)
{
    uint32_t frame_offset = align_up(batch->blob_bytes, FRAME_ALIGN_BYTES);

    if (batch->frame_count >= MAX_FRAMES ||
        (uint64_t)frame_offset + captured_len > MAX_BATCH_BYTES) {
        return -1;
    }

    /* frame_data may point inside the blob itself (when repeating frames);
     * the destination is always past it, so the regions never overlap. */
    memcpy(batch->frame_blob + frame_offset, frame_data, captured_len);

    frame_desc_t *descriptor = &batch->frame_table[batch->frame_count];
    memset(descriptor, 0, sizeof(*descriptor));
    descriptor->blob_offset  = frame_offset;
    descriptor->captured_len = captured_len;
    descriptor->original_len = original_len;
    descriptor->ts_sec       = ts_sec;
    descriptor->ts_frac      = ts_frac;
    descriptor->client_flags = flags;
    if (captured_len < original_len) {
        descriptor->client_flags |= FRAME_FLAG_TRUNCATED;
    }

    batch->frame_count++;
    batch->blob_bytes   = frame_offset + captured_len;
    batch->frame_bytes += captured_len;
    return 0;
}

static int batch_allocate(frame_batch_t *batch)
{
    memset(batch, 0, sizeof(*batch));
    batch->frame_table = calloc(MAX_FRAMES, sizeof(frame_desc_t));
    /* calloc so alignment padding between frames is always zero */
    batch->frame_blob  = calloc(1, MAX_BATCH_BYTES);
    if (batch->frame_table == NULL || batch->frame_blob == NULL) {
        fprintf(stderr, "[batch] out of memory allocating %u-byte batch\n",
                MAX_BATCH_BYTES);
        batch_free(batch);
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------- load -- */
int batch_load_from_pcap(const char *pcap_path, frame_batch_t *batch)
{
    pcap_global_header_t global_header;
    int needs_byte_swap = 0;

    if (batch_allocate(batch) != 0) {
        return -1;
    }

    FILE *capture_file = fopen(pcap_path, "rb");
    if (capture_file == NULL) {
        fprintf(stderr, "[batch] cannot open capture '%s': %s\n",
                pcap_path, strerror(errno));
        batch_free(batch);
        return -1;
    }

    if (fread(&global_header, sizeof(global_header), 1, capture_file) != 1) {
        fprintf(stderr, "[batch] '%s' is too short to be a pcap file\n",
                pcap_path);
        goto load_failed;
    }

    /* --- identify byte order and timestamp resolution from the magic --- */
    switch (global_header.magic) {
    case PCAP_MAGIC_USEC:                                         break;
    case PCAP_MAGIC_NSEC:      batch->timestamps_in_ns = 1;       break;
    case PCAP_MAGIC_USEC_SWAP: needs_byte_swap = 1;               break;
    case PCAP_MAGIC_NSEC_SWAP: needs_byte_swap = 1;
                               batch->timestamps_in_ns = 1;       break;
    case PCAPNG_MAGIC:
        fprintf(stderr, "[batch] '%s' is pcapng. In Wireshark use File > "
                "Save As and pick \"Wireshark/tcpdump/... - pcap\".\n",
                pcap_path);
        goto load_failed;
    default:
        fprintf(stderr, "[batch] '%s': unknown magic 0x%08X, not a pcap file\n",
                pcap_path, global_header.magic);
        goto load_failed;
    }

    if (needs_byte_swap) {
        global_header.version_major   = swap_u16(global_header.version_major);
        global_header.snapshot_length = swap_u32(global_header.snapshot_length);
        global_header.link_type       = swap_u32(global_header.link_type);
    }

    if (global_header.link_type != LINKTYPE_ETHERNET) {
        if (global_header.link_type == LINKTYPE_LINUX_SLL ||
            global_header.link_type == LINKTYPE_LINUX_SLL2) {
            fprintf(stderr, "[batch] capture was taken on the 'any' "
                    "interface (no Ethernet headers). Recapture on a single "
                    "interface such as eth0 or Wi-Fi.\n");
        } else {
            fprintf(stderr, "[batch] link type %u is not Ethernet (1); "
                    "only Ethernet captures are supported\n",
                    global_header.link_type);
        }
        goto load_failed;
    }

    /* --- read every record until EOF or the batch is full --- */
    uint8_t  frame_buffer[MAX_FRAME_BYTES];
    uint32_t record_number = 0;
    uint32_t oversized_records = 0;

    for (;;) {
        pcap_record_header_t record_header;
        size_t bytes_read = fread(&record_header, 1, sizeof(record_header),
                                  capture_file);
        if (bytes_read == 0 && feof(capture_file)) {
            break;                                   /* clean end of file   */
        }
        if (bytes_read != sizeof(record_header)) {
            if (ferror(capture_file)) {
                fprintf(stderr, "[batch] read error: %s\n", strerror(errno));
                goto load_failed;
            }
            fprintf(stderr, "[batch] warning: partial record header at end "
                    "of file ignored\n");
            break;
        }
        record_number++;

        if (needs_byte_swap) {
            record_header.ts_sec       = swap_u32(record_header.ts_sec);
            record_header.ts_frac      = swap_u32(record_header.ts_frac);
            record_header.captured_len = swap_u32(record_header.captured_len);
            record_header.original_len = swap_u32(record_header.original_len);
        }

        if (record_header.captured_len > PCAP_MAX_RECORD_BYTES) {
            fprintf(stderr, "[batch] record %u claims %u bytes (max %u); file "
                    "looks corrupt\n", record_number,
                    record_header.captured_len, PCAP_MAX_RECORD_BYTES);
            goto load_failed;
        }
        if (record_header.captured_len == 0) {
            continue;                                /* nothing to process  */
        }

        /* Loopback and NIC offloading can record frames far above the
         * Ethernet MTU. Keep the first MAX_FRAME_BYTES (all the headers and
         * the start of the data) and skip the rest; the frame is then marked
         * truncated, exactly like a frame cut by the capture's snaplen. */
        uint32_t bytes_to_keep = record_header.captured_len;
        if (bytes_to_keep > MAX_FRAME_BYTES) {
            bytes_to_keep = MAX_FRAME_BYTES;
            oversized_records++;
        }
        if (fread(frame_buffer, 1, bytes_to_keep, capture_file) != bytes_to_keep ||
            (bytes_to_keep < record_header.captured_len &&
             fseek(capture_file, (long)(record_header.captured_len - bytes_to_keep),
                   SEEK_CUR) != 0)) {
            fprintf(stderr, "[batch] warning: record %u cut off at end of "
                    "file, ignored\n", record_number);
            break;
        }
        if (record_header.original_len < record_header.captured_len) {
            record_header.original_len = record_header.captured_len;
        }
        record_header.captured_len = bytes_to_keep;

        if (batch_append_frame(batch, frame_buffer, record_header.captured_len,
                               record_header.original_len, record_header.ts_sec,
                               record_header.ts_frac, 0) != 0) {
            batch->source_was_cut = 1;               /* batch limits reached */
            break;
        }
    }

    if (fclose(capture_file) != 0) {
        fprintf(stderr, "[batch] warning: fclose failed: %s\n", strerror(errno));
    }
    capture_file = NULL;

    if (oversized_records > 0) {
        printf("[batch] %u frame(s) larger than %u bytes: kept the first %u bytes "
               "of each\n", oversized_records, MAX_FRAME_BYTES, MAX_FRAME_BYTES);
    }
    if (batch->frame_count == 0) {
        fprintf(stderr, "[batch] '%s' contains no usable frames\n", pcap_path);
        goto load_failed;
    }
    batch->source_frame_count = batch->frame_count;

    /* --- replay the capture until the >= 64 KB payload rule is met --- */
    uint32_t replay_index = 0;
    while (batch->frame_bytes < MIN_PAYLOAD_BYTES) {
        const frame_desc_t *source =
            &batch->frame_table[replay_index % batch->source_frame_count];
        if (batch_append_frame(batch, batch->frame_blob + source->blob_offset,
                               source->captured_len, source->original_len,
                               source->ts_sec, source->ts_frac,
                               FRAME_FLAG_REPEATED) != 0) {
            break;                                   /* hit MAX_FRAMES      */
        }
        replay_index++;
        if (replay_index % batch->source_frame_count == 0) {
            batch->repeat_passes++;
        }
    }

    if (batch->frame_bytes < MIN_PAYLOAD_BYTES) {
        fprintf(stderr, "[batch] only %u bytes fit in %u frames, need %u. "
                "Capture larger packets (e.g. HTTP downloads).\n",
                batch->frame_bytes, MAX_FRAMES, MIN_PAYLOAD_BYTES);
        goto load_failed;
    }
    return 0;

load_failed:
    if (capture_file != NULL) {
        fclose(capture_file);
    }
    batch_free(batch);
    return -1;
}

/* --------------------------------------------------------------- clone -- */
int batch_clone(const frame_batch_t *source, frame_batch_t *copy)
{
    if (batch_allocate(copy) != 0) {
        return -1;
    }
    frame_desc_t *table = copy->frame_table;
    uint8_t      *blob  = copy->frame_blob;

    *copy = *source;                                 /* scalar fields       */
    copy->frame_table = table;
    copy->frame_blob  = blob;
    memcpy(table, source->frame_table, source->frame_count * sizeof(frame_desc_t));
    memcpy(blob, source->frame_blob, source->blob_bytes);
    return 0;
}

/* ------------------------------------------------------ fault injection -- */
static int frame_is_ipv4(const frame_batch_t *batch, uint32_t frame_index)
{
    const frame_desc_t *descriptor = &batch->frame_table[frame_index];
    const uint8_t *frame = batch->frame_blob + descriptor->blob_offset;
    return descriptor->captured_len >= ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN &&
           read_be16(frame + 12) == ETHERTYPE_IPV4;
}

unsigned batch_inject_faults(frame_batch_t *batch, unsigned fault_count,
                             uint16_t *injected_indices)
{
    unsigned injected_count = 0;
    if (fault_count == 0 || batch->frame_count == 0) {
        return 0;
    }
    if (fault_count > batch->frame_count) {
        fault_count = batch->frame_count;
    }
    uint32_t spacing = batch->frame_count / (fault_count + 1u);
    if (spacing == 0) {
        spacing = 1;
    }

    /* Start at evenly spaced positions, move forward to the next IPv4 frame
     * that has not been corrupted yet, and flip its header checksum. */
    uint32_t search_start = 0;
    for (unsigned fault = 0; fault < fault_count; fault++) {
        uint32_t candidate = (fault + 1u) * spacing;
        if (candidate < search_start) {
            candidate = search_start;
        }
        while (candidate < batch->frame_count && !frame_is_ipv4(batch, candidate)) {
            candidate++;
        }
        if (candidate >= batch->frame_count) {
            break;                                   /* no IPv4 frames left */
        }
        uint8_t *frame = batch->frame_blob + batch->frame_table[candidate].blob_offset;
        frame[ETH_HEADER_LEN + IPV4_CHECKSUM_OFFSET] ^= 0xFFu;
        injected_indices[injected_count++] = (uint16_t)candidate;
        search_start = candidate + 1u;
    }
    return injected_count;
}

/* Recompute the IPv4 header checksum after changing a header field, so
 * the frame fails on the field that was changed and not on the checksum. */
static void ipv4_fix_checksum(uint8_t *ip_header)
{
    uint32_t sum = 0;
    uint32_t header_len = (ip_header[0] & 0x0Fu) * 4u;
    ip_header[IPV4_CHECKSUM_OFFSET] = 0;
    ip_header[IPV4_CHECKSUM_OFFSET + 1] = 0;
    for (uint32_t offset = 0; offset + 1 < header_len; offset += 2) {
        sum += (uint32_t)((ip_header[offset] << 8) | ip_header[offset + 1]);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    uint16_t checksum = (uint16_t)~sum;
    ip_header[IPV4_CHECKSUM_OFFSET]     = (uint8_t)(checksum >> 8);
    ip_header[IPV4_CHECKSUM_OFFSET + 1] = (uint8_t)checksum;
}

/* Break one frame so that the server rejects it for exactly this reason. */
static void break_frame(frame_batch_t *batch, uint32_t frame_index, frame_status_t reason)
{
    frame_desc_t *descriptor = &batch->frame_table[frame_index];
    uint8_t *frame = batch->frame_blob + descriptor->blob_offset;
    uint8_t *ip_header = frame + ETH_HEADER_LEN;
    uint8_t *l4_header = ip_header + (ip_header[0] & 0x0Fu) * 4u;

    switch (reason) {
    case FRAME_ERR_TOO_SHORT:          /* keep only 12 of its bytes         */
        descriptor->captured_len = 12;
        break;
    case FRAME_ERR_NOT_IPV4:           /* EtherType says IPv6               */
        frame[12] = 0x86;
        frame[13] = 0xDD;
        break;
    case FRAME_ERR_IP_HEADER:          /* IP version 6 in an IPv4 header    */
        ip_header[0] = (uint8_t)(0x60u | (ip_header[0] & 0x0Fu));
        break;
    case FRAME_ERR_IP_CHECKSUM:        /* checksum no longer adds up        */
        ip_header[IPV4_CHECKSUM_OFFSET] ^= 0xFFu;
        break;
    case FRAME_ERR_IP_LENGTH:          /* IP claims 65535 bytes             */
        ip_header[2] = 0xFF;
        ip_header[3] = 0xFF;
        ipv4_fix_checksum(ip_header);
        break;
    case FRAME_ERR_L4_UNSUPPORTED:     /* protocol 1 = ICMP                 */
        ip_header[9] = 1;
        ipv4_fix_checksum(ip_header);
        break;
    case FRAME_ERR_L4_HEADER:          /* TCP header of 4 bytes / UDP length 4 */
        if (ip_header[9] == IP_PROTO_TCP) {
            l4_header[12] = (uint8_t)(0x10u | (l4_header[12] & 0x0Fu));
        } else {
            l4_header[4] = 0;
            l4_header[5] = 4;
        }
        break;
    default:
        break;
    }
}

unsigned batch_inject_every_reason(frame_batch_t *batch, int32_t skip_index,
                                   uint16_t *injected_indices, uint16_t *injected_reasons)
{
    enum { REASONS = FRAME_STATUS_COUNT - 1 };
    uint32_t candidates[MAX_FRAMES];
    uint32_t candidate_count = 0;
    frame_layers_t layers;

    /* Candidates: valid TCP/UDP packets of the capture itself (not the
     * replayed copies), not the packet shown in full. Packets without data
     * (plain ACKs) come first, so no secret is lost from the demo. */
    for (int pass = 0; pass < 2 && candidate_count < REASONS; pass++) {
        candidate_count = 0;
        for (uint32_t index = 0; index < batch->source_frame_count; index++) {
            const frame_desc_t *descriptor = &batch->frame_table[index];
            if ((int32_t)index == skip_index ||
                frame_parse_all(batch->frame_blob + descriptor->blob_offset,
                                descriptor->captured_len, descriptor->original_len,
                                &layers) != FRAME_OK) {
                continue;
            }
            if (pass == 0 && layers.payload_len > 0) {
                continue;
            }
            candidates[candidate_count++] = index;
        }
    }
    if (candidate_count == 0) {
        return 0;
    }

    unsigned injected_count = 0;
    uint32_t used = REASONS < candidate_count ? REASONS : candidate_count;
    for (unsigned reason = 1; reason <= used; reason++) {
        /* spread them through the capture: candidate 0, 1/7, 2/7, ... */
        uint32_t index = candidates[(reason - 1u) * candidate_count / used];
        break_frame(batch, index, (frame_status_t)reason);
        injected_indices[injected_count] = (uint16_t)index;
        injected_reasons[injected_count] = (uint16_t)reason;
        injected_count++;
    }
    return injected_count;
}

/* ------------------------------------------------------ restore headers -- */
void batch_restore_headers(frame_batch_t *sanitized, const frame_batch_t *original)
{
    for (uint32_t index = 0; index < sanitized->frame_count; index++) {
        const frame_desc_t *descriptor = &sanitized->frame_table[index];
        /* headers_len = bytes the server zeroed, also for rejected frames
         * (e.g. Ethernet zeroed before IPv4 failed), so restore those too. */
        if (descriptor->headers_len == 0 ||
            descriptor->headers_len > descriptor->captured_len) {
            continue;
        }
        memcpy(sanitized->frame_blob + descriptor->blob_offset,
               original->frame_blob + descriptor->blob_offset,
               descriptor->headers_len);
    }
}

/* ---------------------------------------------------------------- write -- */
int batch_write_pcap(const frame_batch_t *batch, const char *pcap_path)
{
    FILE *output_file = fopen(pcap_path, "wb");
    if (output_file == NULL) {
        fprintf(stderr, "[batch] cannot create '%s': %s\n",
                pcap_path, strerror(errno));
        return -1;
    }

    pcap_global_header_t global_header = {
        .magic              = batch->timestamps_in_ns ? PCAP_MAGIC_NSEC
                                                      : PCAP_MAGIC_USEC,
        .version_major      = 2,
        .version_minor      = 4,
        .timezone_offset    = 0,
        .timestamp_accuracy = 0,
        .snapshot_length    = MAX_FRAME_BYTES,
        .link_type          = LINKTYPE_ETHERNET
    };
    int write_ok = fwrite(&global_header, sizeof(global_header), 1, output_file) == 1;

    for (uint32_t index = 0; write_ok && index < batch->frame_count; index++) {
        const frame_desc_t *descriptor = &batch->frame_table[index];
        pcap_record_header_t record_header = {
            .ts_sec       = descriptor->ts_sec,
            .ts_frac      = descriptor->ts_frac,
            .captured_len = descriptor->captured_len,
            .original_len = descriptor->original_len
        };
        write_ok = fwrite(&record_header, sizeof(record_header), 1, output_file) == 1 &&
                   fwrite(batch->frame_blob + descriptor->blob_offset, 1,
                          descriptor->captured_len, output_file)
                       == descriptor->captured_len;
    }

    if (!write_ok) {
        fprintf(stderr, "[batch] write to '%s' failed: %s\n",
                pcap_path, strerror(errno));
        fclose(output_file);
        return -1;
    }
    if (fclose(output_file) != 0) {
        fprintf(stderr, "[batch] closing '%s' failed: %s\n",
                pcap_path, strerror(errno));
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------ summary / free -- */
void batch_print_summary(const frame_batch_t *batch)
{
    unsigned truncated_frames = 0;
    for (uint32_t index = 0; index < batch->frame_count; index++) {
        if (batch->frame_table[index].client_flags & FRAME_FLAG_TRUNCATED) {
            truncated_frames++;
        }
    }
    printf("[batch] %u distinct frames from capture%s\n",
           batch->source_frame_count,
           batch->source_was_cut ? " (capture larger than one batch, cut)" : "");
    printf("[batch] %u frames in batch, replayed %u extra full pass(es)\n",
           batch->frame_count, batch->repeat_passes);
    printf("[batch] frame bytes %u (min %u), blob incl. alignment %u\n",
           batch->frame_bytes, MIN_PAYLOAD_BYTES, batch->blob_bytes);
    printf("[batch] descriptor table %zu bytes, timestamps in %s\n",
           batch->frame_count * sizeof(frame_desc_t),
           batch->timestamps_in_ns ? "ns" : "us");
    if (truncated_frames > 0) {
        printf("[batch] warning: %u frames truncated by capture snaplen\n",
               truncated_frames);
    }
}

void batch_free(frame_batch_t *batch)
{
    free(batch->frame_table);
    free(batch->frame_blob);
    memset(batch, 0, sizeof(*batch));
}

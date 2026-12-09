/*
 * pcap_roll.h
 * ----------------------------------------------------------------------------
 * Rolling clean pcap writer (FR-11).
 *
 *   DIR/privgw-YYYYmmdd-HHMMSS-NNNN.pcap.part   file being written
 *   DIR/privgw-YYYYmmdd-HHMMSS-NNNN.pcap        finished (renamed on close)
 *
 * Classic pcap, microsecond timestamps, native byte order, Ethernet (or
 * LINKTYPE_CAN_SOCKETCAN for a CAN gateway: roll_set_linktype(227)).
 * NNNN continues from the highest number already in DIR, so restarts never
 * reuse a name. A file is rotated when the next record would push it past
 * max_bytes. After every close only the newest `keep` finished files stay.
 * The file only ever holds complete records: a failed write (disk full) is
 * cut back to the last complete record with ftruncate().
 * On start-up roll_recover_dir() repairs .part files left by a crash.
 * ----------------------------------------------------------------------------
 */
#ifndef PCAP_ROLL_H
#define PCAP_ROLL_H

#include <stdint.h>
#include <stddef.h>

#define ROLL_BUF_BYTES   (256u * 1024u)
#define ROLL_NAME_MAX    64
#define ROLL_SNAPLEN     65535u

typedef struct {
    char      dir[512];
    uint64_t  max_bytes;
    unsigned  keep;               /* 0 = keep every file                     */
    int       quiet;
    int       fd;                 /* -1 = no file open                       */
    char      name[ROLL_NAME_MAX];/* current file name, with ".part"         */
    uint32_t  next_seq;           /* NNNN of the next file                   */
    uint64_t  file_bytes;         /* bytes of the current file (incl. buffer) */
    uint64_t  file_records;
    uint64_t  committed;          /* bytes of the current file on disk       */
    uint64_t  files_written;      /* finished files this run                 */
    uint64_t  bytes_total;        /* bytes written this run                  */
    uint64_t  write_errors;
    uint64_t  retry_after_ns;     /* after an error: no new file before this */
    size_t    buf_used;
    uint8_t  *buf;                /* ROLL_BUF_BYTES                          */
} pcap_roll_t;

/* Repair leftover .part files in dir: cut to the last complete record and
 * rename (or delete if no record is left). Returns files repaired, or -1. */
int  roll_recover_dir(const char *dir, int quiet);

/* Prepare the writer (creates dir if needed; no file is opened yet).
 * Returns 0 or -1. */
int  roll_init(pcap_roll_t *roll, const char *dir, uint64_t max_bytes,
               unsigned keep, int quiet);

/* Append one record (16-byte pcap record header in native order + data).
 * Opens / rotates files as needed. Returns 0, or -1 if the record was lost
 * (counted in write_errors). */
int  roll_write(pcap_roll_t *roll, const uint8_t rec_hdr[16],
                const uint8_t *data, uint32_t len);

/* Write buffered records to the file. Returns 0 or -1. */
int  roll_flush(pcap_roll_t *roll);

/* Close the current file (flush, fsync, rename .part -> .pcap, prune). */
void roll_close_file(pcap_roll_t *roll);

/* roll_close_file + free the buffer. */
void roll_destroy(pcap_roll_t *roll);

/* The 24-byte global header every output file starts with. */
void roll_global_header(uint8_t out[24]);

/* Link type written into every global header (default 1, Ethernet). Set it
 * once, before the first file is opened. */
void roll_set_linktype(uint32_t linktype);

/* Parse "privgw-YYYYmmdd-HHMMSS-N.pcap[.part]". Returns 1 and the number N
 * (and *is_part), or 0 if name is not a gateway output file. */
int  roll_parse_name(const char *name, uint32_t *seq, int *is_part);

#endif /* PCAP_ROLL_H */

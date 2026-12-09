/*
 * pcap_roll.c
 * ----------------------------------------------------------------------------
 * Rolling clean pcap writer and crash recovery. See pcap_roll.h.
 *
 * Records are collected in a 256 KB buffer and written with write(), so the
 * writer always knows how many bytes of the file are on disk and form
 * complete records ("committed"). A failed write is cut back to that point.
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "pcap_roll.h"
#include "../../common/pg_lat.h"

#define PCAP_MAGIC_USEC        0xA1B2C3D4u
#define PCAP_MAGIC_NSEC        0xA1B23C4Du
#define PCAP_MAGIC_USEC_SWAP   0xD4C3B2A1u
#define PCAP_MAGIC_NSEC_SWAP   0x4D3CB2A1u
#define PCAP_MAX_RECORD        262144u
#define ROLL_PRUNE_MAX         4096
#define ROLL_RETRY_NS          1000000000ull

static uint64_t buf_records;          /* records in roll->buf (writer only)  */
static uint64_t committed_records;    /* records of the file on disk         */

/* ------------------------------------------------------------- helpers -- */
static uint32_t swap_u32(uint32_t value)
{
    return ((value & 0x000000FFu) << 24) | ((value & 0x0000FF00u) << 8) |
           ((value & 0x00FF0000u) >> 8)  | ((value & 0xFF000000u) >> 24);
}

static uint32_t roll_linktype = 1;    /* LINKTYPE_ETHERNET; 227 = CAN    */

void roll_set_linktype(uint32_t linktype)
{
    roll_linktype = linktype;
}

void roll_global_header(uint8_t out[24])
{
    uint32_t magic = PCAP_MAGIC_USEC, zone = 0, sigfigs = 0;
    uint32_t snaplen = ROLL_SNAPLEN, link = roll_linktype;
    uint16_t major = 2, minor = 4;
    memcpy(out, &magic, 4);
    memcpy(out + 4, &major, 2);
    memcpy(out + 6, &minor, 2);
    memcpy(out + 8, &zone, 4);
    memcpy(out + 12, &sigfigs, 4);
    memcpy(out + 16, &snaplen, 4);
    memcpy(out + 20, &link, 4);
}

static int all_digits(const char *text, size_t count)
{
    for (size_t index = 0; index < count; index++) {
        if (text[index] < '0' || text[index] > '9') {
            return 0;
        }
    }
    return 1;
}

int roll_parse_name(const char *name, uint32_t *seq, int *is_part)
{
    /* privgw-YYYYmmdd-HHMMSS-N...N.pcap[.part] */
    if (strncmp(name, "privgw-", 7) != 0 || strlen(name) < 7 + 8 + 1 + 6 + 1 + 1 + 5) {
        return 0;
    }
    const char *cursor = name + 7;
    if (!all_digits(cursor, 8) || cursor[8] != '-' ||
        !all_digits(cursor + 9, 6) || cursor[15] != '-') {
        return 0;
    }
    cursor += 16;
    uint64_t number = 0;
    size_t digits = 0;
    while (cursor[digits] >= '0' && cursor[digits] <= '9' && digits < 9) {
        number = number * 10u + (uint64_t)(cursor[digits] - '0');
        digits++;
    }
    if (digits == 0) {
        return 0;
    }
    cursor += digits;
    if (strcmp(cursor, ".pcap") == 0) {
        *is_part = 0;
    } else if (strcmp(cursor, ".pcap.part") == 0) {
        *is_part = 1;
    } else {
        return 0;
    }
    *seq = (uint32_t)number;
    return 1;
}

/* mkdir -p. Returns 0 or -1 (message printed). */
static int make_dirs(const char *dir)
{
    char path[512];
    size_t length = strlen(dir);
    if (length == 0 || length >= sizeof(path)) {
        fprintf(stderr, "[privgw] bad output folder '%s'\n", dir);
        return -1;
    }
    memcpy(path, dir, length + 1);
    for (size_t index = 1; index <= length; index++) {
        if (path[index] == '/' || path[index] == '\0') {
            char saved = path[index];
            path[index] = '\0';
            if (mkdir(path, 0755) != 0 && errno != EEXIST) {
                fprintf(stderr, "[privgw] cannot create folder '%s': %s\n",
                        path, strerror(errno));
                return -1;
            }
            path[index] = saved;
        }
    }
    struct stat info;
    if (stat(dir, &info) != 0 || !S_ISDIR(info.st_mode)) {
        fprintf(stderr, "[privgw] '%s' is not a folder\n", dir);
        return -1;
    }
    return 0;
}

/* Highest NNNN of any gateway file in dir (0 if none). */
static uint32_t scan_max_seq(const char *dir)
{
    uint32_t highest = 0;
    DIR *folder = opendir(dir);
    if (folder == NULL) {
        return 0;
    }
    struct dirent *entry;
    while ((entry = readdir(folder)) != NULL) {
        uint32_t seq;
        int is_part;
        if (roll_parse_name(entry->d_name, &seq, &is_part) && seq > highest) {
            highest = seq;
        }
    }
    if (closedir(folder) != 0) {
        fprintf(stderr, "[privgw] closedir '%s': %s\n", dir, strerror(errno));
    }
    return highest;
}

/* ------------------------------------------------------------ recovery -- */
/* Cut one .part file back to its last complete record. Returns 1 if a
 * file was kept (renamed), 0 if it was deleted, -1 on error. */
static int recover_one(const char *dir, const char *name, int quiet)
{
    char path[1024], final_path[1024];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) {
        return -1;
    }
    size_t length = strlen(path);
    memcpy(final_path, path, length - 5);              /* drop ".part"      */
    final_path[length - 5] = '\0';

    int fd = open(path, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "[privgw] recover: cannot open '%s': %s\n", path, strerror(errno));
        return -1;
    }
    struct stat info;
    if (fstat(fd, &info) != 0) {
        fprintf(stderr, "[privgw] recover: fstat '%s': %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    uint64_t size = (uint64_t)info.st_size, position = 24, records = 0;
    uint8_t header[24];
    int swap = 0, valid = 0;
    if (pread(fd, header, sizeof(header), 0) == (ssize_t)sizeof(header)) {
        uint32_t magic;
        memcpy(&magic, header, 4);
        valid = (magic == PCAP_MAGIC_USEC || magic == PCAP_MAGIC_NSEC ||
                 magic == PCAP_MAGIC_USEC_SWAP || magic == PCAP_MAGIC_NSEC_SWAP);
        swap  = (magic == PCAP_MAGIC_USEC_SWAP || magic == PCAP_MAGIC_NSEC_SWAP);
    }
    while (valid && position + 16 <= size) {
        uint8_t record[16];
        uint32_t caplen;
        if (pread(fd, record, sizeof(record), (off_t)position) != (ssize_t)sizeof(record)) {
            break;
        }
        memcpy(&caplen, record + 8, 4);
        if (swap) {
            caplen = swap_u32(caplen);
        }
        if (caplen > PCAP_MAX_RECORD || position + 16 + caplen > size) {
            break;                                     /* torn last record  */
        }
        position += 16u + caplen;
        records++;
    }
    int kept = 0;
    if (valid && records > 0) {
        if (position < size && ftruncate(fd, (off_t)position) != 0) {
            fprintf(stderr, "[privgw] recover: ftruncate '%s': %s\n", path, strerror(errno));
        }
        kept = 1;
    }
    if (close(fd) != 0) {
        fprintf(stderr, "[privgw] recover: close '%s': %s\n", path, strerror(errno));
    }
    if (kept) {
        if (rename(path, final_path) != 0) {
            fprintf(stderr, "[privgw] recover: rename '%s': %s\n", path, strerror(errno));
            return -1;
        }
        if (!quiet) {
            printf("[privgw] recovered %s: %llu records, %llu torn bytes cut\n",
                   final_path, (unsigned long long)records,
                   (unsigned long long)(size - position));
        }
        return 1;
    }
    if (unlink(path) != 0) {
        fprintf(stderr, "[privgw] recover: unlink '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (!quiet) {
        printf("[privgw] removed empty leftover %s\n", path);
    }
    return 0;
}

int roll_recover_dir(const char *dir, int quiet)
{
    DIR *folder = opendir(dir);
    if (folder == NULL) {
        return errno == ENOENT ? 0 : -1;
    }
    /* collect first, then repair (renaming while iterating is unsafe) */
    char names[64][ROLL_NAME_MAX];
    int  count = 0, repaired = 0;
    struct dirent *entry;
    while ((entry = readdir(folder)) != NULL && count < 64) {
        uint32_t seq;
        int is_part;
        if (roll_parse_name(entry->d_name, &seq, &is_part) && is_part &&
            strlen(entry->d_name) < ROLL_NAME_MAX) {
            strcpy(names[count++], entry->d_name);
        }
    }
    if (closedir(folder) != 0) {
        fprintf(stderr, "[privgw] closedir '%s': %s\n", dir, strerror(errno));
    }
    for (int index = 0; index < count; index++) {
        if (recover_one(dir, names[index], quiet) > 0) {
            repaired++;
        }
    }
    return repaired;
}

/* -------------------------------------------------------------- pruning -- */
typedef struct {
    uint32_t seq;
    char     name[ROLL_NAME_MAX];
} roll_entry_t;

static int compare_entries(const void *left, const void *right)
{
    const roll_entry_t *a = left, *b = right;
    return (a->seq > b->seq) - (a->seq < b->seq);
}

/* Delete the oldest finished files so only roll->keep remain. Runs once per
 * rotation (not per packet), so the temporary list may be allocated. */
static void prune_old_files(pcap_roll_t *roll)
{
    if (roll->keep == 0) {
        return;
    }
    roll_entry_t *list = malloc(sizeof(roll_entry_t) * ROLL_PRUNE_MAX);
    if (list == NULL) {
        fprintf(stderr, "[privgw] prune: out of memory\n");
        return;
    }
    int count = 0;
    DIR *folder = opendir(roll->dir);
    if (folder == NULL) {
        fprintf(stderr, "[privgw] prune: opendir '%s': %s\n", roll->dir, strerror(errno));
        free(list);
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(folder)) != NULL && count < ROLL_PRUNE_MAX) {
        uint32_t seq;
        int is_part;
        if (roll_parse_name(entry->d_name, &seq, &is_part) && !is_part &&
            strlen(entry->d_name) < ROLL_NAME_MAX) {
            list[count].seq = seq;
            strcpy(list[count].name, entry->d_name);
            count++;
        }
    }
    if (closedir(folder) != 0) {
        fprintf(stderr, "[privgw] closedir '%s': %s\n", roll->dir, strerror(errno));
    }
    qsort(list, (size_t)count, sizeof(roll_entry_t), compare_entries);
    for (int index = 0; index + (int)roll->keep < count; index++) {
        char path[1024];
        if (snprintf(path, sizeof(path), "%s/%s", roll->dir, list[index].name) <
            (int)sizeof(path) && unlink(path) != 0) {
            fprintf(stderr, "[privgw] prune: unlink '%s': %s\n", path, strerror(errno));
        }
    }
    free(list);
}

/* --------------------------------------------------------------- writer -- */
int roll_init(pcap_roll_t *roll, const char *dir, uint64_t max_bytes,
              unsigned keep, int quiet)
{
    memset(roll, 0, sizeof(*roll));
    roll->fd = -1;
    if (strlen(dir) >= sizeof(roll->dir)) {
        fprintf(stderr, "[privgw] output folder name too long\n");
        return -1;
    }
    strcpy(roll->dir, dir);
    roll->max_bytes = max_bytes;
    roll->keep      = keep;
    roll->quiet     = quiet;
    if (make_dirs(dir) != 0) {
        return -1;
    }
    roll->buf = malloc(ROLL_BUF_BYTES);
    if (roll->buf == NULL) {
        fprintf(stderr, "[privgw] out of memory (writer buffer)\n");
        return -1;
    }
    roll->next_seq = scan_max_seq(dir) + 1u;
    buf_records = committed_records = 0;
    return 0;
}

/* Open the next .part file and put the global header in the buffer. */
static int open_new_file(pcap_roll_t *roll)
{
    time_t now = time(NULL);
    struct tm local;
    if (localtime_r(&now, &local) == NULL) {
        memset(&local, 0, sizeof(local));
    }
    for (int attempt = 0; attempt < 100; attempt++) {
        char path[1024];
        int written = snprintf(roll->name, sizeof(roll->name),
                               "privgw-%04d%02d%02d-%02d%02d%02d-%04u.pcap.part",
                               local.tm_year + 1900, local.tm_mon + 1, local.tm_mday,
                               local.tm_hour, local.tm_min, local.tm_sec,
                               (unsigned)roll->next_seq);
        roll->next_seq++;
        if (written < 0 || written >= (int)sizeof(roll->name) ||
            snprintf(path, sizeof(path), "%s/%s", roll->dir, roll->name) >= (int)sizeof(path)) {
            fprintf(stderr, "[privgw] output path too long\n");
            return -1;
        }
        roll->fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (roll->fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            fprintf(stderr, "[privgw] cannot create '%s': %s\n", path, strerror(errno));
            return -1;
        }
    }
    if (roll->fd < 0) {
        fprintf(stderr, "[privgw] no free output file name in '%s'\n", roll->dir);
        return -1;
    }
    roll_global_header(roll->buf);
    roll->buf_used     = 24;
    roll->file_bytes   = 24;
    roll->file_records = 0;
    roll->committed    = 0;
    buf_records = committed_records = 0;
    return 0;
}

int roll_flush(pcap_roll_t *roll)
{
    if (roll->fd < 0 || roll->buf_used == 0) {
        return 0;
    }
    size_t offset = 0;
    while (offset < roll->buf_used) {
        ssize_t written = write(roll->fd, roll->buf + offset, roll->buf_used - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            int error = written < 0 ? errno : ENOSPC;
            if (roll->write_errors == 0 || !roll->quiet) {
                fprintf(stderr, "[privgw] write '%s/%s': %s (%llu records lost)\n",
                        roll->dir, roll->name, strerror(error),
                        (unsigned long long)buf_records);
            }
            roll->write_errors += buf_records;
            /* keep only complete records: cut back to what was committed */
            if (ftruncate(roll->fd, (off_t)roll->committed) != 0 ||
                lseek(roll->fd, (off_t)roll->committed, SEEK_SET) < 0) {
                fprintf(stderr, "[privgw] cannot cut back '%s': %s\n",
                        roll->name, strerror(errno));
            }
            roll->buf_used     = 0;
            roll->file_bytes   = roll->committed;
            roll->file_records = committed_records;
            buf_records        = 0;
            roll->retry_after_ns = pg_now_ns() + ROLL_RETRY_NS;
            roll_close_file(roll);
            return -1;
        }
        offset += (size_t)written;
    }
    roll->committed   += roll->buf_used;
    roll->bytes_total += roll->buf_used;
    committed_records += buf_records;
    roll->buf_used = 0;
    buf_records    = 0;
    return 0;
}

void roll_close_file(pcap_roll_t *roll)
{
    if (roll->fd < 0) {
        return;
    }
    if (roll->buf_used > 0 && roll_flush(roll) != 0) {
        return;                       /* flush failed and closed the file   */
    }
    if (fsync(roll->fd) != 0) {
        fprintf(stderr, "[privgw] fsync '%s': %s\n", roll->name, strerror(errno));
    }
    if (close(roll->fd) != 0) {
        fprintf(stderr, "[privgw] close '%s': %s\n", roll->name, strerror(errno));
    }
    roll->fd = -1;

    char path[1024], final_path[1024];
    if (snprintf(path, sizeof(path), "%s/%s", roll->dir, roll->name) >= (int)sizeof(path)) {
        return;
    }
    size_t length = strlen(path);
    memcpy(final_path, path, length - 5);              /* drop ".part"      */
    final_path[length - 5] = '\0';
    if (committed_records == 0) {
        if (unlink(path) != 0) {
            fprintf(stderr, "[privgw] unlink '%s': %s\n", path, strerror(errno));
        }
    } else if (rename(path, final_path) != 0) {
        fprintf(stderr, "[privgw] rename '%s': %s\n", path, strerror(errno));
    } else {
        roll->files_written++;
        if (!roll->quiet) {
            printf("[privgw] closed %s (%llu frames, %llu bytes)\n", final_path,
                   (unsigned long long)committed_records,
                   (unsigned long long)roll->committed);
        }
    }
    roll->name[0] = '\0';
    prune_old_files(roll);
}

int roll_write(pcap_roll_t *roll, const uint8_t rec_hdr[16],
               const uint8_t *data, uint32_t len)
{
    uint64_t record_bytes = 16u + (uint64_t)len;

    if (roll->fd >= 0 && roll->file_records > 0 &&
        roll->file_bytes + record_bytes > roll->max_bytes) {
        roll_close_file(roll);                         /* rotate            */
    }
    if (roll->fd < 0) {
        if (roll->retry_after_ns != 0 && pg_now_ns() < roll->retry_after_ns) {
            roll->write_errors++;
            return -1;
        }
        if (open_new_file(roll) != 0) {
            roll->retry_after_ns = pg_now_ns() + ROLL_RETRY_NS;
            roll->write_errors++;
            return -1;
        }
    }
    if (roll->buf_used + record_bytes > ROLL_BUF_BYTES && roll_flush(roll) != 0) {
        roll->write_errors++;
        return -1;
    }
    memcpy(roll->buf + roll->buf_used, rec_hdr, 16);
    memcpy(roll->buf + roll->buf_used + 16, data, len);
    roll->buf_used     += (size_t)record_bytes;
    roll->file_bytes   += record_bytes;
    roll->file_records++;
    buf_records++;
    return 0;
}

void roll_destroy(pcap_roll_t *roll)
{
    roll_close_file(roll);
    if (roll->buf != NULL) {
        memset(roll->buf, 0, ROLL_BUF_BYTES);
        free(roll->buf);
        roll->buf = NULL;
    }
}

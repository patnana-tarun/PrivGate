/*
 * resmgr_qnx.c
 * ----------------------------------------------------------------------------
 * PrivGate resource manager: /dev/privgw/{stats,recent,policy,clean}
 * (FR-12, NFR-5). QNX only; on other systems pg_resmgr_start() is a no-op
 * and the gateway mirrors stats/recent/policy into --state-dir instead.
 *
 *   File     Mode  Read                                  Write
 *   stats    0444  one JSON line (gw_stats_json)         refused
 *   recent   0444  one JSON document (gw_recent_json)    refused
 *   policy   0644  "standard\n" (gw_policy_text)         lenient|standard|strict
 *   clean    0444  pcap header + last N clean frames     refused
 *
 * Every file is owned by root (uid 0, gid 0). A non-root `echo strict >
 * /dev/privgw/policy` fails in open() with EACCES because iofunc_open_default()
 * checks the caller's credentials against the mode bits, exactly like a
 * file system would. Root bypasses mode bits, so io_open/io_write below also
 * refuse any write to the three read-only files themselves.
 *
 * Only clean data and numbers pass through here: the gw_* functions never
 * return raw payload bytes (NFR-5).
 *
 * ------------------------------------------------------ how it works (QNX) --
 *  - A resource manager is a process that owns part of the path name space.
 *    resmgr_attach() tells the process manager "send every open() of
 *    /dev/privgw/stats to my channel". The C library turns the client's
 *    open/read/write/close into QNX messages (_IO_CONNECT, _IO_READ,
 *    _IO_WRITE, _IO_CLOSE) sent with MsgSend() to that channel.
 *  - dispatch_create() makes the channel plus a dispatch structure;
 *    dispatch_block() waits in MsgReceive(); dispatch_handler() looks at the
 *    message type and calls our handler from the connect_funcs/io_funcs
 *    tables. iofunc_func_init() fills those tables with the POSIX default
 *    handlers (stat, lseek, close, chmod, ...); we replace open, read, write.
 *  - Each file has an iofunc_attr_t (mode, owner, size, times): the "inode".
 *    Each open() creates an OCB (Open Control Block): per-open state such as
 *    the file offset. We extend the OCB (IOFUNC_OCB_T, defined before
 *    <sys/iofunc.h>) with a per-open snapshot buffer, so `cat` sees one
 *    consistent JSON document taken at open time, read by offset, then EOF.
 *    The iofunc layer allocates OCBs through mount->funcs->ocb_calloc /
 *    ocb_free, which is where we create and free that buffer.
 *  - A read handler answers with MsgReply() (done by the resmgr library when
 *    we return _RESMGR_NPARTS(1) with ctp->iov pointing at the data and
 *    _IO_SET_READ_NBYTES() setting the byte count = read()'s return value).
 *    0 bytes = end of file.
 *  - The dispatch loop runs in its own thread at SCHED_RR priority `prio`
 *    (default 15: below capture 21 and pipeline 20, above the writer 12), so
 *    a busy reader can never delay packet processing.
 *  - pg_resmgr_stop() sends a pulse (MsgSendPulse on a side-channel
 *    connection from message_connect()) to wake the thread from
 *    dispatch_block(); the thread detaches the paths with resmgr_detach()
 *    and exits.
 *
 * clean: the reader first gets the 24-byte pcap global header, then whole
 * pcap records from the gateway's clean-frame tap (gw_clean_read), oldest
 * first, until it has caught up -> EOF. That is the spec's "return the last
 * N frames, then end-of-file" behaviour, so `cat /dev/privgw/clean > c.pcap`
 * and `tcpdump -r /dev/privgw/clean` terminate. No follow mode.
 *
 * Unverified here: written without the QNX SDP (cannot be compiled on the
 * development laptop). Every QNX call follows the QNX 8.0 library reference.
 * ----------------------------------------------------------------------------
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gw_api.h"

#ifdef __QNX__

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <sys/stat.h>

/* Our OCB type must be known before <sys/iofunc.h> so every iofunc/resmgr
 * prototype uses it (QNX "Extending the OCB"). */
struct privgw_ocb;
#define IOFUNC_OCB_T struct privgw_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>

#define RM_PATH_MAX        256
#define RM_STATS_BUF       (16 * 1024)
#define RM_RECENT_BUF      (64 * 1024)
#define RM_POLICY_BUF      64
#define RM_POLICY_WRITE    63          /* longest accepted policy write    */
#define RM_CLEAN_BUF       (96 * 1024) /* > 24 + 16 + 65535: a full record */
#define RM_CLEAN_MAX_BYTES (16u * 1024u * 1024u) /* per open, then EOF      */
#define RM_MSG_MAX         4096

typedef enum { RM_STATS = 0, RM_RECENT, RM_POLICY, RM_CLEAN, RM_FILE_COUNT } rm_kind_t;

/* Extended OCB: the iofunc header MUST be the first member. */
struct privgw_ocb {
    iofunc_ocb_t hdr;          /* offset, ioflag, attr, ... (iofunc layer) */
    rm_kind_t    kind;
    char        *snap;         /* stats/recent/policy: text taken at open  */
    size_t       snap_len;
    uint8_t     *clean_buf;    /* clean: records fetched but not yet sent  */
    size_t       clean_len;
    size_t       clean_off;
    uint64_t     cursor;       /* clean: position in the gateway's tap     */
    int          header_sent;
    size_t       clean_total;  /* clean: bytes served by this open         */
};

typedef struct {
    const char    *name;
    mode_t         mode;
    iofunc_attr_t  attr;       /* the "inode" of /dev/privgw/<name>        */
    int            id;         /* resmgr_attach() link id, -1 if none      */
} rm_file_t;

static rm_file_t rm_files[RM_FILE_COUNT] = {
    [RM_STATS]  = { "stats",  S_IFREG | 0444, { 0 }, -1 },
    [RM_RECENT] = { "recent", S_IFREG | 0444, { 0 }, -1 },
    [RM_POLICY] = { "policy", S_IFREG | 0644, { 0 }, -1 },
    [RM_CLEAN]  = { "clean",  S_IFREG | 0444, { 0 }, -1 },
};

static dispatch_t              *rm_dpp;
static resmgr_connect_funcs_t   rm_connect_funcs;
static resmgr_io_funcs_t        rm_io_funcs;
static iofunc_funcs_t           rm_ocb_funcs;
static iofunc_mount_t           rm_mount;
static pthread_t                rm_thread;
static int                      rm_thread_started;
static volatile int             rm_stop_requested;
static int                      rm_stop_coid = -1;
static int                      rm_stop_code = -1;

/* Which of our four files an attr belongs to. */
static rm_kind_t rm_kind_of(const iofunc_attr_t *attr)
{
    for (int index = 0; index < RM_FILE_COUNT; index++) {
        if (attr == &rm_files[index].attr) {
            return (rm_kind_t)index;
        }
    }
    return RM_STATS;   /* not reached: we only attach these four attrs */
}

/* Fill the per-open snapshot of a text file. Returns 0 or -1 (ENOMEM). */
static int rm_take_snapshot(struct privgw_ocb *ocb)
{
    size_t size = (ocb->kind == RM_RECENT) ? RM_RECENT_BUF
                : (ocb->kind == RM_POLICY) ? RM_POLICY_BUF : RM_STATS_BUF;
    char *text = malloc(size);
    if (text == NULL) {
        return -1;
    }
    size_t length;
    switch (ocb->kind) {
    case RM_RECENT: length = gw_recent_json(text, size); break;
    case RM_POLICY: length = gw_policy_text(text, size); break;
    default:        length = gw_stats_json(text, size);  break;
    }
    if (length >= size) {
        length = size - 1;
    }
    char *shrunk = realloc(text, length + 1);   /* keep only what we use */
    ocb->snap = (shrunk != NULL) ? shrunk : text;
    ocb->snap_len = length;
    return 0;
}

/* ---------------------------------------------------- OCB alloc / free -- */
/* Called by iofunc_ocb_attach() (inside iofunc_open_default) for each
 * successful open(), after the permission check. */
static struct privgw_ocb *rm_ocb_calloc(resmgr_context_t *ctp, iofunc_attr_t *attr)
{
    (void)ctp;
    struct privgw_ocb *ocb = calloc(1, sizeof(*ocb));
    if (ocb == NULL) {
        return NULL;                      /* open() fails with ENOMEM      */
    }
    ocb->kind = rm_kind_of(attr);
    if (ocb->kind == RM_CLEAN) {
        ocb->clean_buf = malloc(RM_CLEAN_BUF);
        if (ocb->clean_buf == NULL) {
            free(ocb);
            return NULL;
        }
        ocb->cursor = gw_clean_begin();   /* oldest frame still in the tap */
        return ocb;
    }
    if (rm_take_snapshot(ocb) != 0) {
        free(ocb);
        return NULL;
    }
    /* st_size shown by ls -l / fstat = size of the newest snapshot */
    attr->nbytes = (off_t)ocb->snap_len;
    return ocb;
}

/* Called by iofunc_close_ocb_default() on the last close() of the OCB. */
static void rm_ocb_free(struct privgw_ocb *ocb)
{
    if (ocb == NULL) {
        return;
    }
    free(ocb->snap);
    free(ocb->clean_buf);
    free(ocb);
}

/* --------------------------------------------------------------- open -- */
/* Refuse write access to the read-only files even for root, then let the
 * default handler do the POSIX checks (mode bits vs. client credentials:
 * a non-root write open of policy gets EACCES here) and attach the OCB. */
static int rm_io_open(resmgr_context_t *ctp, io_open_t *msg,
                      iofunc_attr_t *attr, void *extra)
{
    if (rm_kind_of(attr) != RM_POLICY && (msg->connect.ioflag & _IO_FLAG_WR)) {
        return EROFS;
    }
    return iofunc_open_default(ctp, msg, attr, extra);
}

/* --------------------------------------------------------------- read -- */
/* Serve the snapshot of stats/recent/policy by file offset. */
static int rm_read_snapshot(resmgr_context_t *ctp, struct privgw_ocb *ocb, size_t nbytes)
{
    size_t offset = (ocb->hdr.offset < 0) ? 0 : (size_t)ocb->hdr.offset;
    size_t available = (offset < ocb->snap_len) ? ocb->snap_len - offset : 0;
    size_t count = (nbytes < available) ? nbytes : available;

    _IO_SET_READ_NBYTES(ctp, count);        /* read() returns this         */
    if (count == 0) {
        return _RESMGR_NPARTS(0);           /* end of file                 */
    }
    SETIOV(ctp->iov, ocb->snap + offset, count);
    ocb->hdr.offset += (off_t)count;
    return _RESMGR_NPARTS(1);               /* library does MsgReply()     */
}

/* Serve the clean stream: pcap header, then whole records from the tap
 * until the reader has caught up (or RM_CLEAN_MAX_BYTES), then EOF. The
 * client may read in any chunk size: records are staged in clean_buf. */
static int rm_read_clean(resmgr_context_t *ctp, struct privgw_ocb *ocb, size_t nbytes)
{
    if (ocb->clean_off >= ocb->clean_len) {           /* refill the stage */
        ocb->clean_len = 0;
        ocb->clean_off = 0;
        if (!ocb->header_sent) {
            size_t header = gw_clean_pcap_header(ocb->clean_buf, RM_CLEAN_BUF);
            if (header > RM_CLEAN_BUF) {
                header = 0;
            }
            ocb->clean_len = header;
            ocb->header_sent = 1;
        }
        if (ocb->clean_total < RM_CLEAN_MAX_BYTES) {
            size_t got = gw_clean_read(&ocb->cursor, ocb->clean_buf + ocb->clean_len,
                                       RM_CLEAN_BUF - ocb->clean_len);
            if (got <= RM_CLEAN_BUF - ocb->clean_len) {
                ocb->clean_len += got;
            }
        }
    }
    size_t available = ocb->clean_len - ocb->clean_off;
    size_t count = (nbytes < available) ? nbytes : available;

    _IO_SET_READ_NBYTES(ctp, count);
    if (count == 0) {
        return _RESMGR_NPARTS(0);           /* caught up: end of file      */
    }
    SETIOV(ctp->iov, ocb->clean_buf + ocb->clean_off, count);
    ocb->clean_off   += count;
    ocb->clean_total += count;
    ocb->hdr.offset  += (off_t)count;
    return _RESMGR_NPARTS(1);
}

static int rm_io_read(resmgr_context_t *ctp, io_read_t *msg, struct privgw_ocb *ocb)
{
    /* Checks the OCB was opened for reading (else EBADF). The helper takes
     * the plain iofunc_ocb_t*, i.e. our first member (QNX 8.0 lib ref). */
    int status = iofunc_read_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    /* Only plain read(): no pread()-style offset override or other xtypes. */
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
#ifdef _IO_READ_GET_NBYTES
    size_t nbytes = (size_t)_IO_READ_GET_NBYTES(msg);
#else
    size_t nbytes = (size_t)msg->i.nbytes;
#endif
    /* Mark the access time for stat(); the iofunc layer updates it lazily. */
    ocb->hdr.attr->flags |= IOFUNC_ATTR_ATIME | IOFUNC_ATTR_DIRTY_TIME;

    if (ocb->kind == RM_CLEAN) {
        return rm_read_clean(ctp, ocb, nbytes);
    }
    return rm_read_snapshot(ctp, ocb, nbytes);
}

/* -------------------------------------------------------------- write -- */
/* Only policy is writable: "lenient", "standard" or "strict" (trailing
 * newline/whitespace allowed). Unknown name -> EINVAL. Each write() is one
 * complete policy name (`echo strict > /dev/privgw/policy`). */
static int rm_io_write(resmgr_context_t *ctp, io_write_t *msg, struct privgw_ocb *ocb)
{
    /* Checks the OCB was opened for writing (else EBADF). */
    int status = iofunc_write_verify(ctp, msg, &ocb->hdr, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (ocb->kind != RM_POLICY) {
        return EROFS;
    }
#ifdef _IO_WRITE_GET_NBYTES
    size_t nbytes = (size_t)_IO_WRITE_GET_NBYTES(msg);
#else
    size_t nbytes = (size_t)msg->i.nbytes;
#endif
    if (nbytes == 0) {
        _IO_SET_WRITE_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    if (nbytes > RM_POLICY_WRITE) {
        return EINVAL;                       /* no policy name is that long */
    }
    /* The data follows the io_write header in the client's message; copy it
     * from the client's address space (it may not all be in our receive
     * buffer). */
    char text[RM_POLICY_WRITE + 1];
    ssize_t got = resmgr_msgread(ctp, text, nbytes, sizeof(msg->i));
    if (got < 0) {
        return errno;
    }
    if ((size_t)got != nbytes) {
        return EIO;
    }
    text[got] = '\0';
    size_t length = (size_t)got;
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r' ||
                          text[length - 1] == ' '  || text[length - 1] == '\t')) {
        text[--length] = '\0';
    }
    if (gw_set_policy_by_name(text) != 0) {
        return EINVAL;
    }
    _IO_SET_WRITE_NBYTES(ctp, nbytes);       /* write() returns nbytes      */
    ocb->hdr.attr->flags |= IOFUNC_ATTR_MTIME | IOFUNC_ATTR_CTIME | IOFUNC_ATTR_DIRTY_TIME;
    return _RESMGR_NPARTS(0);
}

/* --------------------------------------------------------- the thread -- */
/* Pulse handler for the stop pulse: nothing to do, dispatch_block() has
 * returned and the loop re-checks rm_stop_requested. */
static int rm_stop_pulse(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)ctp; (void)code; (void)flags; (void)handle;
    return 0;
}

/* Detach every path we attached (clients then get ENOENT/EBADF). */
static void rm_detach_all(void)
{
    for (int index = 0; index < RM_FILE_COUNT; index++) {
        if (rm_files[index].id != -1) {
            if (resmgr_detach(rm_dpp, rm_files[index].id, _RESMGR_DETACH_ALL) == -1) {
                fprintf(stderr, "[resmgr] resmgr_detach(%s): %s\n",
                        rm_files[index].name, strerror(errno));
            }
            rm_files[index].id = -1;
        }
    }
}

/* Receive loop: one message at a time (single-threaded dispatch, so the
 * handlers need no locks of their own). */
static void *rm_thread_main(void *argument)
{
    dispatch_context_t *ctp = argument;
    while (!rm_stop_requested) {
        dispatch_context_t *next = dispatch_block(ctp);   /* MsgReceive()  */
        if (next == NULL) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "[resmgr] dispatch_block: %s\n", strerror(errno));
            break;
        }
        ctp = next;
        if (rm_stop_requested) {
            break;
        }
        if (dispatch_handler(ctp) == -1) {                /* calls handler */
            /* unknown message type: already answered with an error */
        }
    }
    rm_detach_all();
    dispatch_context_free(ctp);
    return NULL;
}

/* Undo a partial start. */
static void rm_cleanup_dispatch(void)
{
    rm_detach_all();
    if (rm_stop_coid != -1) {
        if (ConnectDetach(rm_stop_coid) == -1) {
            fprintf(stderr, "[resmgr] ConnectDetach: %s\n", strerror(errno));
        }
        rm_stop_coid = -1;
    }
    if (rm_dpp != NULL) {
        if (dispatch_destroy(rm_dpp) == -1) {
            fprintf(stderr, "[resmgr] dispatch_destroy: %s\n", strerror(errno));
        }
        rm_dpp = NULL;
    }
}

int pg_resmgr_start(const char *mount_dir, int prio)
{
    if (mount_dir == NULL || mount_dir[0] == '\0' || strcmp(mount_dir, "none") == 0) {
        return 0;
    }
    if (rm_dpp != NULL) {
        return 0;                                    /* already running    */
    }
    if (prio < 1 || prio > 63) {
        fprintf(stderr, "[resmgr] priority %d out of 1..63, using 15\n", prio);
        prio = 15;
    }

    /* Channel + dispatch structure for our messages. */
    rm_dpp = dispatch_create();
    if (rm_dpp == NULL) {
        fprintf(stderr, "[resmgr] dispatch_create: %s\n", strerror(errno));
        return -1;
    }

    /* POSIX default handlers, then ours for open/read/write. */
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &rm_connect_funcs,
                     _RESMGR_IO_NFUNCS, &rm_io_funcs);
    rm_connect_funcs.open = rm_io_open;
    rm_io_funcs.read      = rm_io_read;
    rm_io_funcs.write     = rm_io_write;

    /* Our OCB allocator, reached through the attrs' mount structure. */
    memset(&rm_ocb_funcs, 0, sizeof(rm_ocb_funcs));
    rm_ocb_funcs.nfuncs     = _IOFUNC_NFUNCS;
    rm_ocb_funcs.ocb_calloc = rm_ocb_calloc;
    rm_ocb_funcs.ocb_free   = rm_ocb_free;
    memset(&rm_mount, 0, sizeof(rm_mount));
    rm_mount.funcs = &rm_ocb_funcs;

    resmgr_attr_t resmgr_attr;
    memset(&resmgr_attr, 0, sizeof(resmgr_attr));
    resmgr_attr.nparts_max   = 1;            /* one IOV per reply           */
    resmgr_attr.msg_max_size = RM_MSG_MAX;   /* receive buffer per message  */

    for (int index = 0; index < RM_FILE_COUNT; index++) {
        rm_file_t *file = &rm_files[index];
        char path[RM_PATH_MAX];
        int written = snprintf(path, sizeof(path), "%s/%s", mount_dir, file->name);
        if (written < 0 || (size_t)written >= sizeof(path)) {
            fprintf(stderr, "[resmgr] mount path too long: %s\n", mount_dir);
            rm_cleanup_dispatch();
            return -1;
        }
        /* mode + root ownership; NULL dattr/info = no parent dir, no client */
        iofunc_attr_init(&file->attr, file->mode, NULL, NULL);
        file->attr.uid   = 0;
        file->attr.gid   = 0;
        file->attr.mount = &rm_mount;
        file->id = resmgr_attach(rm_dpp, &resmgr_attr, path, _FTYPE_ANY, 0,
                                 &rm_connect_funcs, &rm_io_funcs, &file->attr);
        if (file->id == -1) {
            int error_code = errno;
            fprintf(stderr, "[resmgr] resmgr_attach(%s): %s%s\n", path,
                    strerror(error_code),
                    (error_code == EPERM || error_code == EACCES)
                        ? " (run privgw as root: needs PROCMGR_AID_PATHSPACE)" : "");
            rm_cleanup_dispatch();
            return -1;
        }
    }

    /* Stop pulse: a code on our channel plus a side-channel connection to
     * it, so pg_resmgr_stop() can wake the blocked thread. */
    rm_stop_code = pulse_attach(rm_dpp, MSG_FLAG_ALLOC_PULSE, 0, rm_stop_pulse, NULL);
    if (rm_stop_code == -1) {
        fprintf(stderr, "[resmgr] pulse_attach: %s\n", strerror(errno));
        rm_cleanup_dispatch();
        return -1;
    }
    rm_stop_coid = message_connect(rm_dpp, MSG_FLAG_SIDE_CHANNEL);
    if (rm_stop_coid == -1) {
        fprintf(stderr, "[resmgr] message_connect: %s\n", strerror(errno));
        rm_cleanup_dispatch();
        return -1;
    }

    /* Context = receive buffer sized for everything attached above. */
    dispatch_context_t *ctp = dispatch_context_alloc(rm_dpp);
    if (ctp == NULL) {
        fprintf(stderr, "[resmgr] dispatch_context_alloc: %s\n", strerror(errno));
        rm_cleanup_dispatch();
        return -1;
    }

    /* The loop thread at SCHED_RR prio (NFR-6: 1..63, no privilege). */
    pthread_attr_t thread_attr;
    struct sched_param param = { .sched_priority = prio };
    int rc = pthread_attr_init(&thread_attr);
    if (rc == 0) {
        rc = pthread_attr_setinheritsched(&thread_attr, PTHREAD_EXPLICIT_SCHED);
    }
    if (rc == 0) {
        rc = pthread_attr_setschedpolicy(&thread_attr, SCHED_RR);
    }
    if (rc == 0) {
        rc = pthread_attr_setschedparam(&thread_attr, &param);
    }
    rm_stop_requested = 0;
    if (rc == 0) {
        rc = pthread_create(&rm_thread, &thread_attr, rm_thread_main, ctp);
    }
    if (rc != 0) {
        fprintf(stderr, "[resmgr] SCHED_RR %d thread: %s; using default priority\n",
                prio, strerror(rc));
        rc = pthread_create(&rm_thread, NULL, rm_thread_main, ctp);
    }
    (void)pthread_attr_destroy(&thread_attr);
    if (rc != 0) {
        fprintf(stderr, "[resmgr] pthread_create: %s\n", strerror(rc));
        dispatch_context_free(ctp);
        rm_cleanup_dispatch();
        return -1;
    }
    (void)pthread_setname_np(rm_thread, "privgw-resmgr");
    rm_thread_started = 1;
    fprintf(stderr, "[resmgr] serving %s/{stats,recent,policy,clean} at priority %d\n",
            mount_dir, prio);
    return 0;
}

void pg_resmgr_stop(void)
{
    if (!rm_thread_started) {
        return;
    }
    rm_stop_requested = 1;
    /* Wake dispatch_block(); priority -1 = our own priority. */
    if (MsgSendPulse(rm_stop_coid, -1, rm_stop_code, 0) == -1) {
        fprintf(stderr, "[resmgr] stop pulse failed (%s); cancelling thread\n",
                strerror(errno));
        (void)pthread_cancel(rm_thread);   /* MsgReceive is a cancel point */
    }
    int rc = pthread_join(rm_thread, NULL);
    if (rc != 0) {
        fprintf(stderr, "[resmgr] pthread_join: %s\n", strerror(rc));
    }
    rm_thread_started = 0;
    rm_cleanup_dispatch();
}

#else  /* ------------------------------------------------ not QNX: no-op -- */

/* No resource manager outside QNX: the gateway mirrors the files into
 * --state-dir. Returns 0 so the gateway starts normally. */
int pg_resmgr_start(const char *mount_dir, int prio)
{
    (void)mount_dir;
    (void)prio;
    return 0;
}

void pg_resmgr_stop(void)
{
}

#endif /* __QNX__ */

# Codelab: build a QNX resource manager that serves live JSON, plus a supervisor with heartbeat pulses

[Main README](../README.md) | [Architecture](ARCHITECTURE.md) | [Interfaces](INTERFACES.md)

**Time:** about 45 minutes. **Level:** you know C and POSIX, but not QNX. **What you build:** two small programs.

1. A **resource manager** that makes `/dev/demo/stats` appear as a file: `cat` it and you get one line of JSON.
2. A **supervisor** that starts a worker, receives a heartbeat pulse from it every 100 ms, and restarts it when it dies or stops beating.

Every excerpt below is real code from PrivGate: the resource manager is `pkt_gateway/src/resmgr_qnx.c`, the supervisor is `privgw_sup/src/supervisor.c`, the worker side is `pkt_gateway/src/heartbeat_client.c`. You write small versions of the same ideas.

> **Honest note.** PrivGate's QNX-only files were written against the QNX 8.0 library reference and have **not been compiled yet** (no QNX SDP on the development laptop; the first build happens on the Pi). The excerpts are real, the exact signatures are from the QNX documentation, and if a call differs on your SDP the compiler will tell you in the first minute. You need the QNX SDP 8.0 (free non-commercial licence) and a QNX 8.0 target, a Raspberry Pi or QEMU. The Linux build of the supervisor (`make host`) uses a socket pair instead of pulses, so you can try the restart logic without QNX.

## 0. Ideas in five minutes

| Idea | One sentence |
| --- | --- |
| Message passing | QNX processes talk with `MsgSend` (client) and `MsgReceive` / `MsgReply` (server). The kernel copies the data and the client blocks until the reply |
| Channel and connection | A server owns a **channel** (`chid`). A client holds a **connection** (`coid`) to it |
| Pulse | A tiny, **non-blocking** message (an 8-bit code and a 32-bit value). The sender never waits. Perfect for heartbeats and timers |
| Resource manager | A process that owns part of the path space. When someone calls `open("/dev/demo/stats")`, the C library sends QNX messages (`_IO_CONNECT`, `_IO_READ`, `_IO_WRITE`, `_IO_CLOSE`) to it. You answer them. `cat` works with no special client |
| `name_attach` / `name_open` | Register a name like `privgw_sup` under `/dev/name/local/`, and connect to it by name |

## Part 1: the resource manager (about 25 minutes)

### Step 1: the skeleton

Make a folder with `demo_rm.c`. Includes and a global dispatch pointer:

```c
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attr;
```

### Step 2: create the channel and ask for a path

`dispatch_create()` makes the channel; `iofunc_func_init()` fills two tables of handlers with the POSIX defaults (stat, lseek, close, chmod and so on). You then replace only what you need. PrivGate does exactly this (`resmgr_qnx.c`):

```c
rm_dpp = dispatch_create();

/* POSIX default handlers, then ours for open/read/write. */
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &rm_connect_funcs,
                 _RESMGR_IO_NFUNCS, &rm_io_funcs);
rm_connect_funcs.open = rm_io_open;
rm_io_funcs.read      = rm_io_read;
rm_io_funcs.write     = rm_io_write;
```

Then attach the path. Each file has an `iofunc_attr_t`, which is its "inode" (mode, owner, size, times). PrivGate makes every file owned by root:

```c
/* mode + root ownership; NULL dattr/info = no parent dir, no client */
iofunc_attr_init(&file->attr, file->mode, NULL, NULL);
file->attr.uid = 0;
file->attr.gid = 0;
file->id = resmgr_attach(rm_dpp, &resmgr_attr, path, _FTYPE_ANY, 0,
                         &rm_connect_funcs, &rm_io_funcs, &file->attr);
```

For your demo, use the path `/dev/demo/stats` and mode `S_IFREG | 0444` (readable by everyone, no write).

Checkpoint: `resmgr_attach` returns -1 with `EPERM` if you are not root. On the Pi, `su` first. PrivGate prints a hint about `PROCMGR_AID_PATHSPACE` for exactly this case.

### Step 3: the receive loop

The loop is three calls. `dispatch_block()` waits in `MsgReceive()`; `dispatch_handler()` looks at the message type and calls your handler. This is the real loop, trimmed of its error messages:

```c
static void *rm_thread_main(void *argument)
{
    dispatch_context_t *ctp = argument;
    while (!rm_stop_requested) {
        dispatch_context_t *next = dispatch_block(ctp);   /* MsgReceive()  */
        if (next == NULL) {
            if (errno == EINTR) { continue; }
            break;
        }
        ctp = next;
        if (dispatch_handler(ctp) == -1) {                /* calls handler */
            /* unknown message type: already answered with an error */
        }
    }
    ...
}
```

You create the context with `dispatch_context_alloc(dpp)` and may run this loop in your main thread. PrivGate runs it in its own thread at `SCHED_RR` priority 15, below the packet pipeline (20) and above the writer (12), so a busy reader can never delay packet processing.

### Step 4: serve a read

When `cat` calls `read()`, your `io_read` handler runs. The pattern is: verify, compute how many bytes you can give from the current offset, set the byte count, point the reply at your data, and return `_RESMGR_NPARTS(1)` so the library does the `MsgReply()` for you. 0 bytes means end of file. This is PrivGate's `rm_read_snapshot`:

```c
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
```

and the handler around it starts with:

```c
int status = iofunc_read_verify(ctp, msg, ocb, NULL);   /* EBADF if not opened for reading */
if (status != EOK) { return status; }
```

For your demo, build a string like `{"uptime_s":12}\n` and serve it from a `static char` buffer by offset.

### Step 5: why PrivGate keeps a snapshot per open

`cat` may call `read()` several times. If the JSON changed between calls, the reader would see half of one document and half of another. PrivGate therefore extends the **OCB** (Open Control Block: per-open state such as the file offset) with a snapshot buffer taken at `open()` time, and serves it by offset until end of file. You get one consistent JSON document per `open()`. The OCB is allocated through `mount->funcs->ocb_calloc`, which PrivGate points at its own function (`rm_ocb_calloc`). For the demo you can skip this and build the string on every read; remember the trade-off.

### Step 6: make one file writable, root only

PrivGate's `policy` file takes `echo strict > /dev/privgw/policy`. The access rule is not hand-written: the default open handler compares the caller's credentials with the file's mode bits, like a file system. The `open` override only adds a rule for the read-only files:

```c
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
```

The write handler reads the client's bytes with `resmgr_msgread` (they may not all be in your receive buffer), strips the newline, and returns `EINVAL` for an unknown policy name:

```c
int status = iofunc_write_verify(ctp, msg, ocb, NULL);   /* EBADF if not opened for writing */
...
ssize_t got = resmgr_msgread(ctp, text, nbytes, sizeof(msg->i));
```

Make the file mode `0644` and owned by root (uid 0). A normal user's `echo x > file` now fails in `open()` with `EACCES`, and you wrote no permission code.

### Step 7: stop cleanly

A thread blocked in `dispatch_block()` cannot see a flag. PrivGate wakes it with a pulse to itself:

```c
rm_stop_code = pulse_attach(rm_dpp, MSG_FLAG_ALLOC_PULSE, 0, rm_stop_pulse, NULL);
rm_stop_coid = message_connect(rm_dpp, MSG_FLAG_SIDE_CHANNEL);
...
/* later, from pg_resmgr_stop(): */
MsgSendPulse(rm_stop_coid, -1, rm_stop_code, 0);
```

The loop then sees the flag, detaches the paths with `resmgr_detach()` and exits.

### Step 8: try it

```sh
qcc -Vgcc_ntoaarch64le -o demo_rm demo_rm.c    # Pi 4/5 (the repo Makefile uses this variant); gcc_ntox86_64 for QEMU
scp demo_rm qnxuser@10.0.0.1:/tmp/
# on the Pi, as root
/tmp/demo_rm &
ls -l /dev/demo/
cat /dev/demo/stats
echo hello > /dev/demo/stats      # must fail: EROFS or EACCES
```

PrivGate's real version of the same check is `tools/at8_resmgr_test.sh`.

## Part 2: the supervisor with heartbeat pulses (about 20 minutes)

### Step 9: the idea

The worker sends a pulse every 100 ms **only if it is making progress**. The supervisor counts periods without a beat; after three in a row it kills and restarts the worker. A worker that is alive but stuck (deadlock, endless loop, `kill -STOP`) stops beating, so it gets restarted too. A pulse never blocks the sender, so a slow supervisor cannot slow the worker.

### Step 10: register a name and start a timer pulse

The supervisor registers a name so the worker can find it, and uses a POSIX timer that delivers a **pulse** to its own channel every period. From `supervisor.c`:

```c
s->attach = name_attach(NULL, PRIVGW_SUP_NAME, 0);          /* "privgw_sup" */
/* Side-channel connection to our own channel for the timer's pulses. */
s->timer_coid = ConnectAttach(0, 0, s->attach->chid, _NTO_SIDE_CHANNEL, 0);

struct sigevent event;
SIGEV_PULSE_INIT(&event, s->timer_coid, opts->prio, PRIVGW_TICK_PULSE_CODE, 0);
timer_create(CLOCK_MONOTONIC, &event, &s->timer);

struct itimerspec period;                                   /* 100 ms, repeating */
period.it_value.tv_sec  = opts->hb_ms / 1000;
period.it_value.tv_nsec = (long)(opts->hb_ms % 1000) * 1000000L;
period.it_interval      = period.it_value;
timer_settime(s->timer, 0, &period, NULL);
```

`name_attach` fails with `EEXIST` if another supervisor is already running; PrivGate prints that hint.

### Step 11: one loop for messages and pulses

`MsgReceive()` returns a **receive id** for a real message and **0** for a pulse. One loop handles the connect request from the worker, the heartbeat pulses and the timer pulses:

```c
rcvid_t rcvid = MsgReceive(s->attach->chid, &msg, sizeof(msg), &info);
if (rcvid == -1) { /* EINTR: SIGCHLD or SIGTERM woke us, that is fine */ return; }
if (rcvid == 0) {
    handle_pulse(s, opts, &msg.pulse);
    return;
}
if (msg.type == _IO_CONNECT) {
    /* name_open() from the gateway: accept the connection */
    MsgReply(rcvid, EOK, NULL, 0);
    return;
}
MsgError(rcvid, ENOSYS);
```

Why the `_IO_CONNECT` branch: `name_open()` itself sends a connect message to your channel, and it must be answered or the worker's `name_open` fails.

`handle_pulse` is a switch on the pulse code: the heartbeat code calls `on_beat()`; the tick code does nothing (the main loop checks the clock); `_PULSE_CODE_DISCONNECT` means the worker closed its connection or died, so the supervisor calls `ConnectDetach(pulse->scoid)`.

### Step 12: the worker's side, one call

The worker connects once and then sends a pulse per beat. From `heartbeat_client.c`:

```c
int coid = name_open(PRIVGW_SUP_NAME, 0);       /* retried a few times at start-up */
...
/* send one beat; never blocks; priority -1: the pulse carries this thread's own priority */
MsgSendPulse(hb_coid, -1, PRIVGW_HB_PULSE_CODE, (int)sequence);
```

In PrivGate the beat is sent from the main loop every 100 ms **only if all five pipeline threads moved in the last 250 ms**. That is what turns a heartbeat into a health check. Put the same condition in your worker: beat only when the work loop made progress.

### Step 13: spawn, wait, restart

The supervisor starts the worker with `posix_spawnp` and passes environment variables (`PRIVGW_SUP=1`, `PRIVGW_RESTARTS=<n>`). It remembers its own scheduling *before* raising its priority, so the child does not inherit priority 30:

```c
posix_spawnattr_t attr;
posix_spawnattr_init(&attr);
...
posix_spawnattr_setschedpolicy(&attr, s->orig_policy);
posix_spawnattr_setschedparam(&attr, &s->orig_param);
...
posix_spawnp(&pid, opts->child_argv[0], NULL, &attr, opts->child_argv, env);
```

A death is seen at once: `SIGCHLD` interrupts `MsgReceive` (`EINTR`), and the supervisor calls `waitpid(WNOHANG)`. A hang is seen by counting: each timer tick without a beat adds one to `missed`; at three the supervisor sends `SIGKILL` and logs `reason=hang`.

One subtle step is worth copying. Before respawning, the supervisor drains pulses still queued from the dead worker, so none is mistaken for the new worker's first beat:

```c
TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &zero, NULL);
MsgReceivePulse(s->attach->chid, &pulse, sizeof(pulse), NULL);   /* ETIMEDOUT: queue empty */
```

### Step 14: kill it and watch

```sh
build/privgw-sup --log restarts.csv --pidfile privgw.pid -- build/privgw -i cgem0 -o ./out      # Pi 5 (Pi 4: genet0)
kill -9 $(cat privgw.pid)          # crash: restarts after the backoff (default 200 ms)
kill -STOP $(cat privgw.pid)       # hang: no beats, 3 missed, then SIGKILL and restart
cat restarts.csv                   # time_iso, restart_no, reason, exit_status, downtime_ms
```

On the Linux build (`make host`) the same logic runs with a socket pair; the supervisor test does 10x `kill -9` and 10x `kill -STOP` and measured a maximum downtime of about 200 ms on the laptop. QNX numbers are pending (AT-6).

## What you learned

- A resource manager is four tables of handlers plus one loop: `dispatch_create`, `iofunc_func_init`, `resmgr_attach`, then `dispatch_block` and `dispatch_handler`.
- Access control can come from mode bits and the default open handler, not from your own code.
- Per-open state lives in the OCB.
- A pulse is a non-blocking message; `MsgReceive` returns 0 for it.
- A heartbeat sent only when work progressed is a health check, not only a liveness check.

## Where to go next

- Read the whole `pkt_gateway/src/resmgr_qnx.c` (it has a long header comment that explains every step) and `privgw_sup/src/supervisor.c`.
- The design reasons: [ARCHITECTURE.md](ARCHITECTURE.md) section 8.
- The older batch mode uses `MsgSendv` with scatter/gather lists and `MsgDeliverEvent`: [01_concepts.md](batch/01_concepts.md).

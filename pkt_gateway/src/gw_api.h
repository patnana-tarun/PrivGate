/*
 * gw_api.h
 * ----------------------------------------------------------------------------
 * Contract between the PrivGate gateway core (privgw.c and friends, which
 * own all raw data) and the QNX service modules that only ever see CLEAN
 * data or numbers:
 *
 *   resmgr_qnx.c        /dev/privgw/{clean,stats,recent,policy}  (QNX only)
 *   heartbeat_client.c  heartbeat to privgw-sup (QNX pulses / Linux pipe)
 *
 * The gateway core implements the gw_* functions below; the service
 * modules implement pg_resmgr_* and pg_hb_*. Every gw_* function is
 * thread-safe and may be called from the resource-manager thread at any
 * time while the gateway runs.
 * ----------------------------------------------------------------------------
 */
#ifndef GW_API_H
#define GW_API_H

#include <stddef.h>
#include <stdint.h>
#include "../../common/pg_policy.h"

/* ============================ implemented by the gateway core (privgw.c) == */

/* One JSON line + '\n' (format: docs/INTERFACES.md "stats"). Returns the
 * length written (excluding NUL), always NUL-terminated, truncated if needed. */
size_t gw_stats_json(char *buf, size_t size);

/* JSON document of the last clean messages and AI catches
 * (docs/INTERFACES.md "recent"). Never contains raw data. */
size_t gw_recent_json(char *buf, size_t size);

/* Current policy name + '\n', e.g. "standard\n". */
size_t gw_policy_text(char *buf, size_t size);

/* Switch policy at run time (takes effect for the next frame).
 * Returns 0, or -1 if the name is unknown. */
int    gw_set_policy_by_name(const char *name);

/* Clean-stream tap for /dev/privgw/clean: a ring of the most recent
 * sanitized frames (headers kept, payload masked).
 *   gw_clean_begin() returns a cursor positioned at the OLDEST frame still in
 *   the tap (so a new reader gets the last N frames first).
 *   gw_clean_read() copies whole pcap records (16-byte record header +
 *   frame) starting at *cursor into buf, advancing *cursor; it never splits
 *   a record. Returns bytes copied, 0 if the reader has caught up.
 *   If the reader fell behind and frames were overwritten, the cursor jumps
 *   forward to the oldest available frame.
 * The 24-byte pcap global header comes from gw_clean_pcap_header(). */
uint64_t gw_clean_begin(void);
size_t   gw_clean_read(uint64_t *cursor, uint8_t *buf, size_t size);
size_t   gw_clean_pcap_header(uint8_t *buf, size_t size);
/* Block up to timeout_ms for a frame newer than cursor. 1 = data, 0 = timeout. */
int      gw_clean_wait(uint64_t cursor, int timeout_ms);

/* ======================= implemented by the QNX service modules (C2) ===== */

/* Start the /dev/privgw resource manager in its own thread at priority prio.
 * mount_dir is normally "/dev/privgw". On non-QNX builds this is a no-op
 * that returns 0 (the gateway mirrors the files into --state-dir instead).
 * Returns 0 on success, -1 on error (gateway keeps running without it). */
int  pg_resmgr_start(const char *mount_dir, int prio);
void pg_resmgr_stop(void);

/* Heartbeat to the supervisor. Finds the supervisor from the environment
 * set by privgw-sup (PRIVGW_SUP=1; on QNX it name_open()s "privgw_sup",
 * elsewhere it writes to fd PRIVGW_HB_FD). If not supervised, pg_hb_init()
 * returns 0 and pg_hb_beat() does nothing.
 * pg_hb_beat() is called by the gateway's main loop every 100 ms ONLY while
 * all pipeline threads are making progress (so a hung pipeline stops the
 * beats and the supervisor restarts it). */
int  pg_hb_init(void);
void pg_hb_beat(uint32_t sequence);
void pg_hb_close(void);

/* Number of restarts so far, from env PRIVGW_RESTARTS (0 if unset). */
uint32_t pg_hb_restart_count(void);

#endif /* GW_API_H */

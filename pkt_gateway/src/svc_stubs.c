/*
 * svc_stubs.c
 * ----------------------------------------------------------------------------
 * Weak fall-back versions of the QNX service functions of gw_api.h
 * (pg_resmgr_* from resmgr_qnx.c, pg_hb_* from heartbeat_client.c).
 * When those files are linked, their normal (strong) definitions replace
 * these; without them privgw still links and runs unsupervised, without
 * /dev/privgw.
 * ----------------------------------------------------------------------------
 */
#include <stdlib.h>
#include "gw_api.h"

__attribute__((weak)) int pg_resmgr_start(const char *mount_dir, int prio)
{
    (void)mount_dir;
    (void)prio;
    return 0;
}

__attribute__((weak)) void pg_resmgr_stop(void)
{
}

__attribute__((weak)) int pg_hb_init(void)
{
    return 0;
}

__attribute__((weak)) void pg_hb_beat(uint32_t sequence)
{
    (void)sequence;
}

__attribute__((weak)) void pg_hb_close(void)
{
}

__attribute__((weak)) uint32_t pg_hb_restart_count(void)
{
    const char *text = getenv("PRIVGW_RESTARTS");
    return text != NULL ? (uint32_t)strtoul(text, NULL, 10) : 0u;
}

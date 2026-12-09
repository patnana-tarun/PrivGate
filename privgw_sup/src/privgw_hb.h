/*
 * privgw_hb.h
 * ----------------------------------------------------------------------------
 * Heartbeat contract between privgw-sup (privgw_sup/src/supervisor.c) and
 * the supervised gateway (pkt_gateway/src/heartbeat_client.c).
 *
 *   Environment set by privgw-sup for the child:
 *     PRIVGW_SUP=1          "you are supervised, send heartbeats"
 *     PRIVGW_RESTARTS=<n>   restarts so far (shown in /dev/privgw/stats)
 *     PRIVGW_HB_FD=<fd>     non-QNX only: write one byte per beat to this fd
 *
 *   QNX: the supervisor name_attach()es PRIVGW_SUP_NAME; the child
 *   name_open()s it and sends one pulse per beat:
 *     MsgSendPulse(coid, -1, PRIVGW_HB_PULSE_CODE, sequence)
 *
 * Pure preprocessor definitions, included on QNX and on Linux.
 * ----------------------------------------------------------------------------
 */
#ifndef PRIVGW_HB_H
#define PRIVGW_HB_H

#define PRIVGW_SUP_NAME        "privgw_sup"     /* name_attach / name_open   */
/* privgw-sup --name NAME registers NAME instead (e.g. "privgw_sup_can" for a
 * second, CAN gateway) and exports it to the child in this variable, which
 * heartbeat_client.c then name_open()s. */
#define PRIVGW_ENV_SUP_NAME    "PRIVGW_SUP_NAME"

#define PRIVGW_ENV_SUP         "PRIVGW_SUP"
#define PRIVGW_ENV_RESTARTS    "PRIVGW_RESTARTS"
#define PRIVGW_ENV_HB_FD       "PRIVGW_HB_FD"

#define PRIVGW_HB_DEFAULT_MS   100   /* beat period expected by default      */

#ifdef __QNX__
#include <sys/neutrino.h>
/* Pulse codes on the supervisor's channel. _PULSE_CODE_MINAVAIL is the first
 * code free for applications (negative codes belong to the kernel). */
#define PRIVGW_HB_PULSE_CODE     (_PULSE_CODE_MINAVAIL + 7)   /* heartbeat   */
#define PRIVGW_TICK_PULSE_CODE   (_PULSE_CODE_MINAVAIL + 1)   /* sup's timer */
#endif

#endif /* PRIVGW_HB_H */

/* This box's own addresses for the agent's host path (src/offload hostq.c): control and service frames
 * to them keep a share of the host queues when punted transit fills them. */
#ifndef NPUD_HOSTADDR_H
#define NPUD_HOSTADDR_H
#include "daemon.h"

#define HOSTADDR_N4 256
#define HOSTADDR_N6 256
/* addresses (list of IPv4/IPv6 strings, any order, duplicates allowed) -> {lines (agent transaction),
 * want (host-status line once it holds), skipped (addresses past the agent's capacity)}. Loopback,
 * unspecified, multicast and IPv6 link-local are left out: the agent treats those as local by themselves. */
lt *hostaddr_plan(const lt *addrs);
/* write the set when the agent's differs (a new USFP process starts empty); 0 the agent holds it */
int hostaddr_step(npud_ctx *x, const lt *addrs);
#endif

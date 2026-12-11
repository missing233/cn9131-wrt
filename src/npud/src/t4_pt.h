/* IPv4 passthrough (IPIP6, DS-Lite, PPPoE), the "ipv4" rule kind of passthrough.c (agent: t4_pt.c, t4-* commands). */
#ifndef NPUD_T4_PT_H
#define NPUD_T4_PT_H
#include "passthrough.h"

extern const pt_kind ppt_t4;
/* sections: the service's status objects (active, mode, tunnel, device, forward, local, gateway, own_ip)
 * plus router4. {on, want ("on=N sig=<fnv64 of the agent's instance texts>"), lines, in_use,
 *  sections=[{name,tunnel,device,state,block}]}, and v2 when an instance needs t4-ppp or t4-dleg;
 * f->t4_v1 plans those as "agent-unsupported" */
lt *t4_plan(const lt *sections, const lt *ifaces, const ppt_facts *f);
/* the t4-status line of an agent that takes t4-ppp and t4-dleg */
int t4_v2(const lt *line);
#endif

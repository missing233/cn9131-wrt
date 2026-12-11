/* PPPoE passthrough, the "pppoe" rule kind of passthrough.c (agent: pppoe_pt.c, pt-* commands). */
#ifndef NPUD_PPPOE_PT_H
#define NPUD_PPPOE_PT_H
#include "passthrough.h"

extern const pt_kind ppt_pppoe;
/* {on, want, lines, attach, in_use, ports=[{name,reason}], wans=[{iface,device,reason}],
 *  sections=[{name,wan,state,downstream=[{name,state}]}], downstream=[agent index -> name], dbridge, dwan, wbridge} */
lt *ppt_plan(const lt *sections, const lt *ifaces, const ppt_facts *f);
/* The legs {dpdk,dsa,vid} of a bridge, or of dev, an 802.1Q device on it (accel_bridge_underlay, a bond
 * member standing for its usable slaves); NULL and *why without one. */
lt *ppt_bridge_legs(const ppt_facts *f, const char *dev, const char *bridge, const char **why);
/* ACCEL_W_OAD for an 802.1ad VLAN device, 0 for 802.1Q, -1 when the kernel reports no TPID for dev */
int ppt_vlan_tpid(const ppt_facts *f, const char *dev);
/* PPPoE relay inside the bridges of the network configuration (the agent's br_relay.c) */
extern const pt_kind ppt_relay;
lt *rl_plan(const lt *sections, const lt *ifaces, const ppt_facts *f);
/* clients of one pt-clients reply; dbridge: agent index -> bridge of a domain downstream; *next: following
 * start, -1 done, -2 bad reply */
lt *ppt_parse_clients(const lt *line, const lt *downstream, const lt *dbridge, int *next);
#endif

/* rtnetlink facts and the event socket. Text helpers render the lines the native_tunnel parsers
 * read. */
#ifndef NPUD_NL_H
#define NPUD_NL_H
#include "lt.h"

lt *nl_tc_qdiscs(void);                       /* list {dev,kind,handle,root=true|nil} (tc -j qdisc show) */
lt *nl_tc_mirred(const char *dev);            /* list {kind="mirred",to_dev=…} of ingress filters */
lt *nl_link_text(const char *dev);            /* "… ip6tnl ipip6 remote R local L dev U …" or NULL */
lt *nl_vlan_proto(const char *dev);           /* a VLAN device's TPID "8100"/"88a8", else NULL */
lt *nl_link_kind(const char *dev);            /* {kind=IFLA_INFO_KIND, link=IFLA_LINK device}, either absent; NULL no such device */
struct nlmsghdr;
int nl_link_kind_parse(struct nlmsghdr *h, int idx, char kind[32], int *link);  /* 1 when h is RTM_NEWLINK of idx */
lt *nl_addr4_text(const char *dev);           /* "inet a.b.c.d/len" lines */
lt *nl_addrs(void);                           /* every IPv4/IPv6 address of this namespace, as text */
lt *nl_route6_text(const char *peer, const char *from);   /* "PEER via GW dev DEV src SRC" */
lt *nl_neigh6_text(const char *addr, const char *dev);    /* "ADDR dev DEV lladdr MAC STATE" */
int nl_offload_flag_get(const char *dev);     /* 0/1, -3 attribute absent, -1 error */
int nl_offload_flag_set(const char *dev, int v);

/* event socket: returns fd; nl_events_read() returns a bitmask of NLE_* seen and sets
 * *running to the IFF_RUNNING state of the last link message about dev (0 if deleted).
 * NLE_FAILOVER: a bond changed its active slave (IFLA_EVENT_BONDING_FAILOVER). */
enum { NLE_LINK = 1, NLE_ADDR = 2, NLE_ROUTE = 4, NLE_NEIGH = 8, NLE_TC = 16, NLE_FAILOVER = 32 };
int nl_events_open(void);
int nl_events_open_ns(void);
int nl_events_read(int fd, const char *dev, int *running);

/* xfrm_nl.c: NETLINK_XFRM, read only. Event socket for the policy group; a policy dump as
 * the list steer_plan() reads (xfrm_parse_policies), NULL when the dump failed. */
int xfrm_events_open(void);
int xfrm_events_read(int fd);          /* 1 when a policy message arrived (or the socket overran) */
lt *xfrm_policy_dump(void);
int xfrm_expire_offloaded(void);   /* soft-expire every SA on the NPU so charon rekeys it; count or -1 */

/* pppoe_sid.c: the PPPoE session of one pppd ("<sid> <mac> <dev>\n", as npucmd pppoe-sid) */
lt *pppoe_sid_of(int pid);
#endif

#ifndef SWITCHD_BRVLAN_H
#define SWITCHD_BRVLAN_H
/* Kernel bridge VLAN table: the RTM_GETLINK AF_BRIDGE dump (RTEXT_FILTER_BRVLAN_COMPRESSED) and the
 * per-port change filter for RTM_NEWLINK AF_BRIDGE notifications. Stable rtnetlink ABI, no Linux
 * headers, so it builds on the host. */
#include "sv.h"
#include <stddef.h>
#include <stdint.h>

#define BRVLAN_RTM_NEWLINK 16
#define BRVLAN_RTM_DELLINK 17
#define BRVLAN_AF_BRIDGE 7
#define BRVLAN_IFLA_PROTINFO 12
#define BRVLAN_IFLA_IFNAME 3
#define BRVLAN_IFLA_AF_SPEC 26
#define BRVLAN_IFLA_EXT_MASK 29
#define BRVLAN_INFO 2                 /* IFLA_BRIDGE_VLAN_INFO */
#define BRVLAN_FILTER_COMPRESSED 8    /* RTEXT_FILTER_BRVLAN_COMPRESSED */
#define BRVLAN_F_PVID 0x2
#define BRVLAN_F_UNTAGGED 0x4
#define BRVLAN_F_RANGE_BEGIN 0x8
#define BRVLAN_F_RANGE_END 0x10

/* buf: concatenated netlink messages. Returns { ifname: [ {lo, hi, untagged, pvid}, ... ] } (one
 * entry per device in the dump, [] when it has no VLAN), or NULL with *err set. */
sv *brvlan_parse(const unsigned char *buf, size_t len, const char **err);

/* RTM_NEWLINK / RTM_DELLINK AF_BRIDGE notifications (br_ifinfo_notify: a bridge port's IFLA_PROTINFO
 * and its VLAN table in IFLA_AF_SPEC, sent for STP state changes, brport sysfs writes, ip link
 * set ... type bridge_slave, bridge vlan). One (ifindex, hash of the VLAN table and of the port
 * attributes hardware eligibility depends on) per port seen. */
#define BRPORT_SEEN 512
typedef struct { int n; struct { int ifindex; uint32_t hash; } e[BRPORT_SEEN]; } brport_seen;
/* msg: one netlink message. 1 when the facts of the port may have changed and a reconcile is due:
 * its VLAN table or eligibility attributes differ from the last notification (or it is new), it
 * was deleted, or the message is the bridge's own (no IFLA_PROTINFO). 0 otherwise. */
int brport_notify(brport_seen *t, const unsigned char *msg, size_t len);
#endif

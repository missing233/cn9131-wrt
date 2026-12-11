/* Passthrough control (passthrough.c): each section type of /etc/config/passthrough is one rule kind
 * of the agent's direct forwarding. A kind plans its agent table from its sections; the runner
 * compares the agent's state line with the plan and reprograms only on a difference, which also
 * covers a restarted USFP. */
#ifndef NPUD_PASSTHROUGH_H
#define NPUD_PASSTHROUGH_H
#include "daemon.h"

/* Device facts the plans need (sysfs on the device, tables in tests). */
typedef struct ppt_facts {
	void *ud;
	lt *(*master)(void *ud, const char *dev);     /* master device name or NULL */
	/* a bond: {mode, policy (xmit_hash_policy), slaves=[...], usable=[the slaves it transmits on, in the order
	 * of its slave array]}; NULL: not a bond */
	lt *(*bond)(void *ud, const char *dev);
	lt *(*members)(void *ud, const char *bridge); /* list of port names */
	/* a filtering bridge's port VLANs {port={pvid, vids={["<vid>"]="t"|"u"}}} (the bridge's own entry also
	 * proto="88a8" on an 802.1ad bridge); NULL: the bridge does not filter */
	lt *(*brvlans)(void *ud, const char *bridge);
	lt *(*mac)(void *ud, const char *dev);        /* "aa:bb:cc:dd:ee:ff" or NULL */
	/* an IPv4-in-IPv6 tunnel interface: {proto, ipaddr, local6, peer6, device (underlay), local_mac,
	 * peer_mac (next hop), mtu} or {proto, reason} */
	lt *(*tunnel)(void *ud, const char *iface);
	/* add or delete a local FDB entry on a bridge; 0 ok */
	int (*fdb)(void *ud, const char *bridge, const char *mac, int add);
	int (*ifindex)(void *ud, const char *dev);    /* 0: no such device */
	/* take or release one promiscuity reference on a device, counted beside every other holder's; 0 ok */
	int (*promisc)(void *ud, int ifindex, int on);
	/* what decides whether Linux forwards a bridge's PPPoE frames unchanged: {why (a global reason, absent
	 * when none), age (FDB ageing, s), ports={member={state,isolated,locked,learning}}, protected, hwonly
	 * (npu.ko l2port parameters as read), excl=[MACs the bridge places itself: local and static FDB
	 * entries, its VLAN devices' addresses]}; NULL: not known (no relay) */
	lt *(*relay)(void *ud, const char *bridge);
	/* NULL while switchd sees no bridge firewall (facts.host_filtering false), else the reason */
	const char *(*bridge_fw)(void *ud);
	lt *(*vproto)(void *ud, const char *dev);     /* a VLAN device's TPID "8100"/"88a8", else NULL */
	int t4_v1;    /* the agent's t4-status has no v=2: it takes neither t4-ppp nor t4-dleg */
} ppt_facts;
/* sysfs and kernel facts; tunnel() takes the npud_ctx as ud */
extern const ppt_facts ppt_sysfs;

/* One rule kind. plan() returns a table with at least
 *   on      bool: the kind has something to program
 *   want    the agent state line (as state() reduces it) the plan leads to
 *   lines   the agent batch that programs it (one transaction, idempotent)
 *   in_use  list of front ports the kind forwards on (WAN and downstream)
 *   promisc (optional) list of devices that must receive frames for other MACs; the runner holds them
 * plus whatever the page shows; refresh() (optional) adds live data to an applied plan. */
typedef struct pt_kind {
	const char *type;          /* section type in /etc/config/passthrough, also the ubus key */
	const char *status_cmd;    /* agent command answered by one "OK ..." line, '\n' terminated */
	lt *(*plan)(const lt *sections, const lt *ifaces, const ppt_facts *f);
	lt *(*state)(const lt *status_line);
	void (*refresh)(npud_ctx *x, lt *plan, const ppt_facts *f);   /* also called when the kind is off */
	/* where the sections come from; NULL: the sections of that type in /etc/config/passthrough */
	lt *(*source)(npud_ctx *x);
} pt_kind;

/* ifaces: {interface=[{interface,device}], device=[device sections]} of the network configuration */
lt *passthrough_ifaces(npud_ctx *x);
/* worker round over all kinds: {<type>={plan view, status, error}} */
lt *passthrough_step(npud_ctx *x, const ppt_facts *f);
/* keys of a plan that are agent command text, not status for ubus */
void passthrough_strip(lt *plan);
#endif

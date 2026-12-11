/* SPDX-License-Identifier: GPL-2.0 */
/* npu.ko core <-> subsystem interface: a subsystem is sub_<name>.c including its module source
 * through npu_sub.h. Interfaces live only under /proc/npu, /sys/kernel/npu and npu.ko parameters. */
#ifndef NPU_CORE_H
#define NPU_CORE_H

#include <linux/printk.h>
#include <linux/types.h>

/* Success-path detail is compiled in only with -DXGS_VERBOSE (kbuild.sh VERBOSE=1);
 * a release build logs failures alone. */
#ifdef XGS_VERBOSE
#define npu_vinfo(fmt, ...)	pr_info(fmt, ##__VA_ARGS__)
#define npu_verr(fmt, ...)	pr_err(fmt, ##__VA_ARGS__)
#else
#define npu_vinfo(fmt, ...)	no_printk(fmt, ##__VA_ARGS__)
#define npu_verr(fmt, ...)	no_printk(fmt, ##__VA_ARGS__)
#endif

struct proc_dir_entry;
struct kobject;
struct net;

struct npu_subsys {
	const char *name;		/* subsystem name = switch parameter = parameter prefix */
	int  (*init)(void);		/* the former module_init */
	void (*exit)(void);		/* the former module_exit */
	int  (*precheck)(char *why, size_t len);	/* before start; non-zero = not started, why says so */
	void (*pre_start)(void);	/* before every start (reset probe structures for re-registration) */
	void (*post_start)(void);
	void (*pre_stop)(void);
	int  (*status)(char *buf, size_t len);	/* while running: extra key=value text for its status line */
};

#define NPU_CAT_(a, b) a##b
#define NPU_CAT(a, b) NPU_CAT_(a, b)
#define NPU_STR_(x) #x
#define NPU_STR(x) NPU_STR_(x)

extern struct proc_dir_entry *npu_proc_dir;	/* /proc/npu */
extern struct kobject *npu_sysfs_kobj;		/* /sys/kernel/npu */

/* The private network namespace of the NPU side devices (npu_netns.c): NULL until a holder
 * handed it in through /proc/npu/netns. No reference is taken; the core holds the namespace
 * for as long as npu.ko is loaded. */
struct net *npu_netns(void);
int npu_netns_init(void);
void npu_netns_exit(void);

/* Load-time fix of the vendor prophandler module (npu_prophandler.c): its per-device entries
 * are matched by device, not by name. Parameter prophandler_fix reports the outcome. */
void npu_prophandler_init(void);
void npu_prophandler_exit(void);

/* SFOS policy state in the closed vendor modules, driven from inside the kernel (npu_sfos.c). */
int npu_sfos_init(char *why, size_t len);	/* resolve the handlers; -ENOENT when sp2fp/sfos_hooks are absent */
void npu_sfos_exit(void);
int npu_sfos_offload_mode_set(bool on);		/* what the sysctl write did: fp_offload_mode and the USFP RPC */
int npu_sfos_offload_resync(bool on);		/* after an NPU restart: set the value and push the whole USFP config again */
int npu_sfos_offload_mode_get(void);		/* current fp_offload_mode, or -errno */
int npu_sfos_newevent(void);			/* advance the policy revision (the sysctl write) */
int npu_sfos_revision(void);			/* current revision, or -errno */
u16 npu_sfos_state_num(void);			/* sfos_hooks global state number; 0 = not resolved */
unsigned long npu_ksym(const char *name);	/* any kernel or module ("module:symbol") symbol; 0 when absent */
void *npu_text_sym(const char *name);		/* address of a function of a module ("module:symbol"), not exported ones too */
struct module *npu_sfos_hold_module(void *addr);	/* reference on the module holding addr; after npu_sfos_init */
int npu_sfos_module_used(const char *name);		/* loaded and referenced; after npu_sfos_init */

struct nf_conn;
/* Lookup: -1 inactive, 0 no rewrite, 1 six-bit DSCP in value. */
int npu_dscpkeep_lookup(const struct nf_conn *ct, unsigned int dir, u8 *value);
void npu_dscpkeep_invalidate(void);
int npu_perpkt_pinned(const struct nf_conn *ct);	/* 1 pinned, 0 not, -1 inactive */
struct nn_ruleset;
/* Rule set consumers, called by ruleev after every walk (npu_nft.h); rs NULL: the walk failed,
 * nothing is known. Process context, no lock held; rs is freed when they return. */
void npu_perpkt_rescan(const struct nn_ruleset *rs);
void npu_perpkt_offloadable(const char *target, bool on);	/* the NPU applies this target itself */
/* TTL/HL: -1 inactive, 0 no action, 1 NPU action word in action: bits 0-15 usfp_mflow_entry_opr.rsvd,
 * 16-22 opr_bf.rsvd (usfp-patches/ttl_set.S). */
int npu_ttlkeep_word(const struct nf_conn *ct, unsigned int dir, u32 *action);
void npu_ttlkeep_invalidate(void);
int npu_ttlkeep_pinned(const struct nf_conn *ct);	/* 1 pinned, 0 not, -1 inactive */
void npu_ttlkeep_rescan(const struct nn_ruleset *rs);
void npu_dscpkeep_rescan(const struct nn_ruleset *rs);
void npu_ruleev_refresh(void);
bool npu_ruleev_kick(void);				/* run ruleev's coalesced work without a revision; false = ruleev is stopped */
unsigned int npu_ruleev_legacy(void);			/* NN_FAM_* whose iptables-legacy tables may hold rules */
/* brnf (brnf_verdict.h). Recompute from ruleev's walk, or with followed = false when ruleev stops
 * following rule changes; true = what l2fwd may track changed. */
bool npu_brnf_recompute(const struct nn_ruleset *rs, bool followed);
struct net_device;
/* npu_swdev.c, rcu held: devices no NPU path starts or ends at */
bool npu_sw_dev(struct net_device *dev);
bool npu_sw_name(const unsigned char *name, unsigned int len);	/* every device the name prefix selects */
bool npu_sw_index(unsigned int ifindex);
bool npu_sw_addr(u8 family, const unsigned char *addr, const unsigned char *mask, unsigned int len);
bool npu_brnf_track(const struct net_device *br, u8 pf);	/* l2fwd, rcu held: bridged frames of this family may get its tracker */
bool npu_bondnh_bond_ok(struct net_device *dev);	/* l2fwd, l3dev: flows through this bond get member next hops */
struct neighbour;
void npu_bondnh_for_each_route(void (*fn)(const struct neighbour *n, u16 index, void *arg), void *arg);
struct sk_buff;
void npu_fwdct_bridged(struct sk_buff *skb, struct nf_conn *ct, int dir);	/* l2fwd: a packet of a bridged connection it forwards */
/* l3dev -> bondnh: a bound L3 device whose underlay is a bond. info lacks the egress LIF; the frame
 * the kernel hashes is PPPoE (ppp) or IPv6 saddr->daddr around the packet, sent to peer. */
#include <linux/in6.h>
#include <uapi/net/sfos/fastpath/fastpath_defs.h>
struct npu_l3_egress {
	struct net_device *under;
	struct fp_nhop_program_info info;
	u8 peer[6];
	int leg;	/* bridge underlay: the member l3dev follows (ifindex, 0 = none) */
	bool ppp;
	struct in6_addr saddr, daddr;
};
bool npu_l3dev_bond_egress(const struct net_device *dev, bool v6, struct npu_l3_egress *e);
/* bondnh -> l3dev: ESP of an l3dev on a bond (underlay, or the bridge leg the peer is behind), or of
 * a bond that carries the SA itself (dev is the bond or its 802.1Q device), or of a bridge that carries
 * it with the peer behind a bond member (dev is the bridge or its VLAN device). All frames of an SA share the outer header, so
 * the bond sends them on one slave (tx); the peer may send them in on any usable slave (rx, tx among
 * them). References held until npu_bondnh_esp_put. */
#define NPU_ESP_SLAVES	16
struct npu_esp_slaves {
	struct net_device *tx;
	int n;
	struct net_device *rx[NPU_ESP_SLAVES];
};
struct xfrm_state;
int npu_bondnh_esp_slaves(struct net_device *dev, const struct xfrm_state *x, struct npu_esp_slaves *s);
/* The link address of SA x's peer on dev: the neighbour of the route to it. false while there is none
 * (rcu held, process context). */
bool npu_bondnh_esp_peer(struct net_device *dev, const struct xfrm_state *x, u8 *mac);
void npu_bondnh_esp_put(struct npu_esp_slaves *s);
bool npu_bondnh_tx_slave(const struct net_device *bond, const struct net_device *slave);	/* rcu held */
bool npu_bondnh_esp_mode(const struct net_device *bond, bool *native);	/* a mode whose slaves carry ESP SAs */
/* bondnh -> l3dev: the port the NPU looks the inbound SAs of every slave of an active-backup, balance-xor or
 * 802.3ad bond up on (agent em table, USFP esp_key.S): the front port of the first slave. A slave PortN.V
 * is deleted when it leaves the bond; PortN never is. Interface ids (USFP LIF >> 12) of all
 * slaves and the VID a slave PortN.V receives on (0 untagged); every slave must be an NPU port. rcu held,
 * no references. */
struct npu_esp_group {
	struct net_device *canon;
	int canon_lif, n;
	int lif[NPU_ESP_SLAVES];
	u16 vid[NPU_ESP_SLAVES];
};
int npu_bondnh_esp_group(struct net_device *bond, struct npu_esp_group *g);
void npu_bondnh_invalidate(void);
/* brnh -> l3dev: the member of a bridge a MAC is behind, as an NPU next hop (member ifindex, its
 * port's LIF, outer VID on the wire, all tags of the wire as the adapter's code). RTNL held; -EXDEV:
 * behind a bond. */
/* The tags on a leg's wire, as the NPU adapter's link-layer code (src/offload/src/adapter.c): bits 0-11
 * outer VID, bit 12 outer 802.1ad, bits 13-24 inner VID, bit 25 inner 802.1ad. The NPU next hop and
 * ingress LIF carry the outer VID as one 802.1Q tag; the adapter converts. */
#define NPU_W_OAD	(1u << 12)
#define NPU_W_IAD	(1u << 25)
struct npu_br_leg {
	int ifindex;
	struct net_device *dev;		/* the port, or the bond of a bond member (-EXDEV) */
	int lif;
	u16 vlan;
	u32 wire;
};
int npu_brnh_leg(struct net_device *route, const u8 *mac, int keep, struct npu_br_leg *leg);
/* brnh -> l3dev: the member the bridge sends a frame of route (the bridge, its VLAN device) to mac on
 * now, one 802.1Q tag at most; no member on an FDB miss. rcu held, bh off. */
int npu_brnh_port(struct net_device *route, const u8 *mac, struct npu_br_leg *leg);
/* brnh -> l3dev: neighbours behind a re-tagged bridge member (xgs_brnh.c, brnh_rt). l3dev's status
 * lists them, its bind names the tag of the adapter context npud programmed, its unbind takes it back
 * (key NULL: all). */
struct seq_file;
void npu_brnh_retag_show(struct seq_file *m);
int npu_brnh_retag_set(const char *key, const char *under, const u8 *tag, u32 wire);
void npu_brnh_retag_clear(const char *key);
/* npu_brmst.c: whether vid is in the forwarding per-VLAN STP state on port of a VLAN filtering bridge
 * (port == br: the bridge's own VLAN), rcu. False without a table: npu_brmst_sync (RTNL) builds a
 * missing one at once, changes are picked up by a work within milliseconds. */
bool npu_brmst_fwd(const struct net_device *br, const struct net_device *port, u16 vid);
void npu_brmst_sync(struct net_device *br);
int npu_brmst_init(void);
void npu_brmst_exit(void);
void npu_l3dev_ipsec_gate_opened(void);	/* npu_sfos -> l3dev: SAs of earlier bindings go back to the NPU */
bool npu_l2port_blocked(const struct net_device *dev, u16 vid);	/* l2fwd: l2port drops this wire VID on dev */
bool npu_hwdom_pair(const struct net_device *in, const struct net_device *out);	/* l2fwd, rcu held: ports of one bridge the chip forwards between */
bool npu_vlif_seen(int ifindex, u16 vid);		/* l2fwd: a tagged frame on a bridge without VLAN filtering: LIF (port, tag), true once it exists */

#endif

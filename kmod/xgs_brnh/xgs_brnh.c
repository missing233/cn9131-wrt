// SPDX-License-Identifier: GPL-2.0
/* brnh: offload connections routed through a bridge. Clears the vendor BRIDGE_DEVIN/DEVOUT flags on
 * routed packets and gives bridge neighbours an NPU nhop resolved through the bridge FDB. */
#include <linux/seq_file.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/if_bridge.h>
#include <linux/netfilter_bridge.h>
#include <linux/if_vlan.h>
#include <linux/etherdevice.h>
#include <linux/hash.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>
#include <net/net_namespace.h>
#include <net/dst.h>
#include <net/neighbour.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/sfos/fastpath/sp_defs.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>	/* brings in br_private.h and fastpath_core.h */

MODULE_LICENSE("GPL");

#include "../xgs_ndev.h"
#include "../npu/npu_core.h"

/* dev_addr points at the first dev_addrs entry (dev_addr_init) and MAC changes write through it. */
static int xgs_abi_selfcheck(void)
{
	struct net_device *dev;
	int checked = 0, capable = 0;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		const struct netdev_hw_addr *ha = list_first_entry(&dev->dev_addrs.list, struct netdev_hw_addr, list);

		if (dev->type != ARPHRD_ETHER)
			continue;
		if (xgs_dev_addr(dev) != ha->addr) {
			rcu_read_unlock();
			npu_verr("brnh: dev_addr offset self-check failed on %s\n", dev->name);
			return -EINVAL;
		}
		checked++;
		if (xgs_fp_capable(dev)) {
			capable++;
			if (xgs_fp_lifindex(dev) < 0 || xgs_fp_lifindex(dev) > 127) {
				rcu_read_unlock();
				npu_verr("brnh: fp_lifindex self-check failed on %s (%d)\n",
				       dev->name, xgs_fp_lifindex(dev));
				return -EINVAL;
			}
		}
	}
	rcu_read_unlock();
	if (!checked) {
		npu_verr("brnh: ABI self-check found no Ethernet device\n");
		return -EINVAL;
	}
	npu_vinfo("brnh: ABI self-check ok (%d ethernet devs, %d fp_capable)\n", checked, capable);
	return 0;
}
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("NPU next-hop for neighbours on Linux bridges + clear BRIDGE_DEVIN/DEVOUT for routed flows");

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = active (default), 0 = hook passes through, GC keeps running");

static bool clear_brflags = true;
module_param(clear_brflags, bool, 0644);
MODULE_PARM_DESC(clear_brflags, "clear UST BRIDGE_DEVIN/DEVOUT on routed (non-bridged) packets");

static bool src_mac_port;
module_param(src_mac_port, bool, 0644);
MODULE_PARM_DESC(src_mac_port, "nhop src MAC: 0 = bridge MAC (default), 1 = member port MAC (4.14 proven)");

static bool copy_mflow = true;
module_param(copy_mflow, bool, 0644);
MODULE_PARM_DESC(copy_mflow, "copy NPU microflow metadata into ct for routed packets carrying nf_bridge info (default 1)");

static bool fdb_miss_keep;
module_param(fdb_miss_keep, bool, 0644);
MODULE_PARM_DESC(fdb_miss_keep, "FDB entry aged out: 0 = delete nhop (default, safe), 1 = keep nhop");

static unsigned int gc_interval_ms = 1000;
module_param(gc_interval_ms, uint, 0644);
MODULE_PARM_DESC(gc_interval_ms, "GC period in ms (default 1000)");

static unsigned int max_entries = 1024;
module_param(max_entries, uint, 0644);
MODULE_PARM_DESC(max_entries, "max bridge neighbours with NPU nhop (default 1024)");

static unsigned long st_mflow_copy;
module_param_named(stat_mflow_copy, st_mflow_copy, ulong, 0444);
static unsigned long st_cleared, st_alloc, st_update, st_del, st_alloc_err, st_update_err,
		     st_fdb_miss, st_not_capable, st_unsupported, st_nomem, st_entries, st_evicted, st_retag_full;
module_param_named(stat_cleared_brflags, st_cleared, ulong, 0444);
module_param_named(stat_nhop_alloc, st_alloc, ulong, 0444);
module_param_named(stat_nhop_update, st_update, ulong, 0444);
module_param_named(stat_nhop_del, st_del, ulong, 0444);
module_param_named(stat_nhop_alloc_err, st_alloc_err, ulong, 0444);
module_param_named(stat_nhop_update_err, st_update_err, ulong, 0444);
module_param_named(stat_fdb_miss, st_fdb_miss, ulong, 0444);
module_param_named(stat_member_not_capable, st_not_capable, ulong, 0444);
module_param_named(stat_unsupported, st_unsupported, ulong, 0444);
module_param_named(stat_nomem, st_nomem, ulong, 0444);
module_param_named(stat_entries, st_entries, ulong, 0444);
module_param_named(stat_evicted, st_evicted, ulong, 0444);
module_param_named(stat_retag_full, st_retag_full, ulong, 0444);


/* Bridges get fp_capable=1 (sp_connection_offload checks only that), offload_disable=1 (no vendor
 * nhop with a wrong LIF) and fp_lifindex=127 (invalid LIF) while loaded; restored at unload. */
static bool bridge_capable = true;
module_param(bridge_capable, bool, 0444);
MODULE_PARM_DESC(bridge_capable, "mark bridge devices fp_capable (lif 127, offload_disable) while loaded (default 1)");

struct brnh_brdev {
	struct list_head list;
	int ifindex;
	int lifindex;
	u8 offdis, capable;
};
static LIST_HEAD(brnh_brdevs);		/* protected by rtnl (notifiers and init/exit hold rtnl or run single-threaded) */

/* One VLAN layer (802.1Q, or the protocol the bridge filters) above a bridge is a routed neighbour
 * domain of its own. l3 (frames the NPU adapter re-tags: l3dev legs, re-tagged neighbours): an 802.1ad
 * device on a bridge without filtering too. */
static struct net_device *brnh_base_l3(struct net_device *dev, bool l3)
{
	if (is_vlan_dev(dev)) {
		struct net_device *br = vlan_dev_priv(dev)->real_dev;
		bool filt = netif_is_bridge_master(br) && br_vlan_enabled(br);
		__be16 vp = vlan_dev_vlan_proto(dev);
		u16 proto = ETH_P_8021Q;

		/* an 802.1ad device on a filtering bridge only if it filters 802.1ad: the tag is the bridge's VLAN */
		if (filt && br_vlan_get_proto(br, &proto))
			return NULL;
		if ((vp != htons(proto) && !(l3 && !filt && vp == htons(ETH_P_8021AD))) || !vlan_dev_vlan_id(dev) ||
		    vlan_dev_priv(dev)->nr_egress_mappings)
			return NULL;
		dev = br;
	}
	return netif_is_bridge_master(dev) ? dev : NULL;
}
static struct net_device *brnh_base(struct net_device *dev) { return brnh_base_l3(dev, true); }

static void brnh_bridge_poke(struct net_device *dev)
{
	struct brnh_brdev *b;
	char *base = (char *)dev;

	if (!bridge_capable || !brnh_base(dev))
		return;
	list_for_each_entry(b, &brnh_brdevs, list)
		if (b->ifindex == dev->ifindex)
			return;
	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return;
	b->ifindex = dev->ifindex;
	b->lifindex = *(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX);
	b->offdis = base[XGS_NDEV_OFF_OFFLOAD_DIS];
	b->capable = base[XGS_NDEV_OFF_FP_CAPABLE];
	list_add_tail(&b->list, &brnh_brdevs);
	*(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX) = 127;
	base[XGS_NDEV_OFF_OFFLOAD_DIS] = 1;
	base[XGS_NDEV_OFF_FP_CAPABLE] = 1;
	pr_info("brnh: %s marked fp_capable (was lif=%d dis=%u cap=%u)\n",
		dev->name, b->lifindex, b->offdis, b->capable);
}

static void brnh_bridge_restore(struct net_device *dev, bool dev_alive)
{
	struct brnh_brdev *b, *tmp;

	list_for_each_entry_safe(b, tmp, &brnh_brdevs, list) {
		if (dev && b->ifindex != dev->ifindex)
			continue;
		if (dev_alive && dev) {
			char *base = (char *)dev;

			*(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX) = b->lifindex;
			base[XGS_NDEV_OFF_OFFLOAD_DIS] = b->offdis;
			base[XGS_NDEV_OFF_FP_CAPABLE] = b->capable;
			npu_vinfo("brnh: %s restored (lif=%d dis=%u cap=%u)\n",
				dev->name, b->lifindex, b->offdis, b->capable);
		}
		list_del(&b->list);
		kfree(b);
	}
}

static int brnh_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	/* A recorded device keeps its marks across UP: sp2fp dev_event only reads the
	 * net_device and hands sp2fp_update_lif a (cfg, mask) copy, and usfp_firewall
	 * usfp_netdev_event rewrites fp fields on REGISTER of VLAN devices only. */
	if (event == NETDEV_REGISTER || event == NETDEV_UP)
		brnh_bridge_poke(dev);
	else if (event == NETDEV_UNREGISTER)
		brnh_bridge_restore(dev, true);
	return NOTIFY_DONE;
}

static struct notifier_block brnh_netdev_nb = { .notifier_call = brnh_netdev_event };

static void brnh_bridge_poke_all(void)
{
	struct net_device *dev;

	rtnl_lock();
	for_each_netdev(&init_net, dev)
		brnh_bridge_poke(dev);
	rtnl_unlock();
}

static void brnh_bridge_restore_all(void)
{
	struct brnh_brdev *b, *tmp;

	rtnl_lock();
	list_for_each_entry_safe(b, tmp, &brnh_brdevs, list) {
		struct net_device *dev = __dev_get_by_index(&init_net, b->ifindex);

		if (dev) brnh_bridge_restore(dev, true);
		else {
			list_del(&b->list);
			kfree(b);
		}
	}
	rtnl_unlock();
}

/* bridge neighbour -> NPU nhop table */
struct brnh_entry {
	struct list_head	list;
	struct neighbour	*neigh;		/* holds a reference */
	struct fp_nhop_program_info info;
	u8			ha[ETH_ALEN];	/* the neighbour's MAC the entry was made for */
	int			port_ifindex;	/* member port ifindex (may be a VLAN subinterface) */
	u16			index;		/* NPU nhop index */
	u16			rev;
};

static LIST_HEAD(brnh_list);
static DEFINE_SPINLOCK(brnh_lock);
static struct delayed_work brnh_gc_work;

/* Offloaded flows never select their entry again, so an idle entry may still
 * carry them. Replace it only when full; the delay bounds revocation churn. */
#define EVICT_IDLE (30 * HZ)
/* Selection is lockless, so it stamps a neighbour hash bucket instead of the
 * entry; a collision can only make an entry look more recently used. */
#define SEEN_BITS 10
static unsigned long brnh_seen[1 << SEEN_BITS];
static unsigned long evict_after;

static unsigned long *brnh_stamp(const struct neighbour *n)
{
	return &brnh_seen[hash_ptr(n, SEEN_BITS)];
}

/* resolution result */
struct brnh_resolve {
	struct net_device *port;	/* member port the FDB points at (may be a VLAN subinterface) */
	struct net_device *real;	/* underlying pport */
	u16 vlan_id;			/* the NPU next hop's tag: the outer VID */
	u32 wire;			/* the tags on the member's wire (NPU_W_*) */
};

/* Under RCU: the tags of the routed VLAN on member port's wire and port's pport (*real; a bond for a
 * bond member). vid: the VLAN of a filtering bridge (the port's untagged flag decides), else 0 and tag
 * the VLAN device's VID. strict: a member VLAN device with egress priority mappings is refused (the
 * adapter writes no per-packet PCP). -ENOENT: the port does not carry the VLAN. */
static int brnh_wire(struct net_device *port, u16 vid, u16 tag, __be16 tproto, bool strict,
		     struct net_device **real, u32 *code)
{
	struct bridge_vlan_info vi;
	u32 c;

	if (vid) {
		if (br_vlan_get_info_rcu(port, vid, &vi))
			return -ENOENT;
		tag = (vi.flags & BRIDGE_VLAN_INFO_UNTAGGED) ? 0 : vid;
	}
	c = tag ? tag | (tproto == htons(ETH_P_8021AD) ? NPU_W_OAD : 0) : 0;
	*real = port;
	if (is_vlan_dev(port)) {
		if (!vlan_dev_vlan_id(port) || (strict && vlan_dev_priv(port)->nr_egress_mappings))
			return -EOPNOTSUPP;
		/* the bridge's tag rides inside the member device's */
		c = (c & 4095) << 13 | (c & NPU_W_OAD ? NPU_W_IAD : 0) | vlan_dev_vlan_id(port) |
		    (vlan_dev_vlan_proto(port) == htons(ETH_P_8021AD) ? NPU_W_OAD : 0);
		*real = vlan_dev_priv(port)->real_dev;
	}
	*code = c;
	return 0;
}

/* Another member on the same pport whose wire starts with the same outer VID but differs: the two
 * would share one NPU next hop and ingress LIF (port, VID), so neither is a leg (npud drops both
 * contexts by the same rule). Port states are not looked at: npud does not see them. RCU. */
static bool brnh_collides(struct net_device *brdev, struct net_device *port, struct net_device *real,
			  u16 vid, u16 tag, __be16 tproto, u32 code)
{
	struct list_head *iter = &brdev->adj_list.lower;
	struct net_device *q, *qr;
	u32 qc;

	while ((q = netdev_next_lower_dev_rcu(brdev, &iter)))
		if (q != port && !brnh_wire(q, vid, tag, tproto, false, &qr, &qc) && qr == real &&
		    (qc & 4095) == (code & 4095) && qc != code)
			return true;
	return false;
}

#define BRNH_PORT_BLOCK (BR_ISOLATED | BR_PORT_LOCKED | BR_VLAN_TUNNEL)

/* the (slave, VID) LIFs of a bond leg tagged by a VLAN device on a bridge without filtering (RCU) */
static void brnh_vlif_slaves(struct net_device *bond, u16 vlan)
{
	struct list_head *iter = &bond->adj_list.lower;
	struct net_device *slave;

	while ((slave = netdev_next_lower_dev_rcu(bond, &iter)))
		npu_vlif_seen(slave->ifindex, vlan);
}

/* Under RCU, resolve the neighbour with MAC ha on bridge brdev to an fp_capable member port.
 * keep (an ifindex, 0 = none; caller holds RTNL when set): on an FDB miss this member is the answer
 * while it can still send. Returns 0, -ENOENT (no usable FDB entry), -ENODEV (member cannot use the
 * NPU), -EXDEV (bond member: bondnh owns it) or -EOPNOTSUPP (unsupported topology).
 * how: BRNH_ONE_TAG, the wire is one 802.1Q tag at most; else the NPU adapter re-tags the frames to any
 * wire (802.1ad, two tags): BRNH_L3DEV an l3dev leg, BRNH_NEIGH a neighbour (brnh_rt). */
enum { BRNH_ONE_TAG, BRNH_L3DEV, BRNH_NEIGH };
static int brnh_resolve(struct net_device *route, const u8 *ha, int keep, struct brnh_resolve *r, int how)
{
	struct net_device *brdev = brnh_base_l3(route, how != BRNH_ONE_TAG), *port, *real;
	struct net_bridge_fdb_entry *fdb;
	struct net_bridge_port *bp;
	struct bridge_vlan_info vi;
	u16 vid = 0, vlan = is_vlan_dev(route) ? vlan_dev_vlan_id(route) : 0, proto = ETH_P_8021Q;
	__be16 tproto = is_vlan_dev(route) ? vlan_dev_vlan_proto(route) : htons(ETH_P_8021Q);
	bool route_tag, mst;
	u32 code;
	int err;

	if (!brdev || !netif_running(route) || !netif_carrier_ok(route))
		return -EOPNOTSUPP;
	/* MST: the bridge sends by the port's per-VLAN state, the port state is not used (should_deliver) */
	mst = br_mst_enabled(brdev);
	if (br_vlan_enabled(brdev)) {
		if (br_vlan_get_proto(brdev, &proto))
			return -EOPNOTSUPP;
		vid = vlan;
		if (!vid && (br_vlan_get_pvid_rcu(brdev, &vid) || !vid))
			return -EOPNOTSUPP;
		/* the bridge sends only in its own VLANs, and only while they are forwarding (br_dev_xmit) */
		if (br_vlan_get_info_rcu(brdev, vid, &vi) || !(vi.flags & BRIDGE_VLAN_INFO_BRENTRY) ||
		    !npu_brmst_fwd(brdev, brdev, vid))
			return -ENOENT;
	}
	route_tag = vlan && !vid;
	fdb = br_fdb_find_rcu(netdev_priv(brdev), ha, vid);
	if (fdb) {
		if (test_bit(BR_FDB_LOCAL, &fdb->flags) || test_bit(BR_FDB_LOCKED, &fdb->flags))
			return -ENOENT;
		bp = READ_ONCE(fdb->dst);
		if (!bp || (!mst && READ_ONCE(bp->state) != BR_STATE_FORWARDING) ||
		    (READ_ONCE(bp->flags) & BRNH_PORT_BLOCK))
			return -ENOENT;
		port = bp->dev;
	} else {
		/* an aged entry is not a move: the frames of a moved peer re-point the FDB */
		port = keep ? dev_get_by_index_rcu(dev_net(brdev), keep) : NULL;
		if (!port || netdev_master_upper_dev_get_rcu(port) != brdev ||
		    (!mst && br_port_get_stp_state(port) != BR_STATE_FORWARDING) ||
		    br_port_flag_is_set(port, BRNH_PORT_BLOCK))
			return -ENOENT;
	}
	if (vid) {
		if (!npu_brmst_fwd(brdev, port, vid))
			return -ENOENT;
		tproto = htons(proto);
	}
	err = brnh_wire(port, vid, vid ? 0 : vlan, tproto, true, &real, &code);
	if (err)
		return err;
	/* an NPU next hop writes one 802.1Q tag (fp_nhop_program_info.oif_index.vlan_id, TPID 0x8100) */
	if (code > 4095 && how == BRNH_ONE_TAG)
		return -EOPNOTSUPP;
	if ((how == BRNH_L3DEV || code > 4095) && brnh_collides(brdev, port, real, vid, vid ? 0 : vlan, tproto, code))
		return -EOPNOTSUPP;
	vlan = code & 4095;
	r->port = port;
	r->real = real;
	r->vlan_id = vlan;
	r->wire = code;
	/* Bond paths use per-flow selection in bondnh, never a shared neighbour. */
	if (netif_is_bond_master(real)) {
		if (route_tag || code > 4095)
			brnh_vlif_slaves(real, vlan);
		return -EXDEV;
	}
	/* the vendor flags of a member 802.1ad or stacked VLAN device are cleared by l3dev's qinq_guard;
	 * a re-tagged leg's next hop is the pport's LIF and the device's flags are not used */
	if (is_vlan_dev(real) || netif_is_bridge_master(real) ||
	    !netif_running(port) || !netif_carrier_ok(port) ||
	    !xgs_fp_capable(real) || xgs_fp_offload_disable(real) ||
	    (code < 4096 && (!xgs_fp_capable(port) || xgs_fp_offload_disable(port))) ||
	    xgs_fp_lifindex(real) < 0 || xgs_fp_lifindex(real) >= 127)
		return -ENODEV;
	/* the vendor has a LIF for (port, VID) of an 802.1Q device on the port only: the tag of a VLAN
	 * device on a bridge without filtering, and the outer VID of a re-tagged leg (the form the adapter
	 * hands to the NPU), have no micro-flow until vlif creates one */
	if (port == real ? vlan && (route_tag || code > 4095) : (code & NPU_W_OAD))
		npu_vlif_seen(real->ifindex, vlan);
	return 0;
}

/* l3dev, RTNL held: the member of the bridge under route that mac is behind, as an NPU next hop.
 * keep: the member resolved last time (see brnh_resolve). -EXDEV: the member is a bond (or a VLAN
 * device on one), leg->dev the bond; bondnh picks the slave per flow. */
int npu_brnh_leg(struct net_device *route, const u8 *mac, int keep, struct npu_br_leg *leg)
{
	struct net_device *br = brnh_base_l3(route, true);
	struct brnh_resolve r;
	int err;

	if (br)
		npu_brmst_sync(br);
	local_bh_disable();	/* npu_vlif_seen's lock is also taken in softirq context */
	rcu_read_lock();
	err = brnh_resolve(route, mac, keep, &r, BRNH_L3DEV);
	if (!err || err == -EXDEV) {
		leg->ifindex = r.port->ifindex;
		leg->dev = r.real;
		leg->lif = err ? XGS_LIF_NONE : xgs_fp_lifindex(r.real);
		leg->vlan = r.vlan_id;
		leg->wire = r.wire;
	}
	rcu_read_unlock();
	local_bh_enable();
	return err;
}

/* l3dev (rcu held, bh off): the member a frame that route, a bridge or its VLAN device, sends to mac
 * leaves on now, with the one 802.1Q tag it has on the wire. An FDB miss is no member: the bridge
 * floods the frame. Returns as npu_brnh_leg. */
int npu_brnh_port(struct net_device *route, const u8 *mac, struct npu_br_leg *leg)
{
	struct brnh_resolve r;
	int err = brnh_resolve(route, mac, 0, &r, BRNH_ONE_TAG);

	if (!err || err == -EXDEV) {
		leg->ifindex = r.port->ifindex;
		leg->dev = r.real;
		leg->lif = err ? XGS_LIF_NONE : xgs_fp_lifindex(r.real);
		leg->vlan = r.vlan_id;
		leg->wire = r.wire;
	}
	return err;
}

/* A neighbour behind a member whose wire is not one 802.1Q tag (r->wire > 4095). Its next hop carries
 * a tag MAC and the outer VID as 802.1Q; the adapter context npud programs for the tag puts the neighbour's MAC and the wire tags in, and the reverse on receive. An entry
 * is the request: npud reads it in l3dev's status, programs the context and names the tag (bind). */
#define BRNH_RT_MAX	16
#define BRNH_RT_IDLE	(30 * HZ)
struct brnh_rt {
	int route, port, real;		/* ifindexes: the bridge or its VLAN device (0 = free), member, pport */
	u32 wire;
	u8 ha[ETH_ALEN], local[ETH_ALEN], tag[ETH_ALEN];	/* tag: zero until npud names it */
	unsigned long seen;
};
static struct brnh_rt brnh_rts[BRNH_RT_MAX];	/* brnh_lock */

static struct brnh_rt *brnh_rt_find(int route, const u8 *ha)
{
	struct brnh_rt *rt;

	for (rt = brnh_rts; rt < brnh_rts + BRNH_RT_MAX; rt++)
		if (rt->route == route && ether_addr_equal(rt->ha, ha))
			return rt;
	return NULL;
}

/* brnh_lock held: the entry of a neighbour resolved to r, made or brought up to date (a changed leg
 * loses the tag: npud programs the context again). NULL when the table is full. */
static struct brnh_rt *brnh_rt_get(struct net_device *route, const u8 *ha, const struct brnh_resolve *r)
{
	struct brnh_rt *rt = brnh_rt_find(route->ifindex, ha);

	if (!rt) {
		rt = brnh_rt_find(0, (const u8[ETH_ALEN]){});
		if (!rt) {
			st_retag_full++;
			return NULL;
		}
		ether_addr_copy(rt->ha, ha);
		rt->route = route->ifindex;
		rt->port = 0;
	}
	if (rt->port != r->port->ifindex || rt->real != r->real->ifindex || rt->wire != r->wire ||
	    !ether_addr_equal(rt->local, xgs_dev_addr(route))) {
		rt->port = r->port->ifindex;
		rt->real = r->real->ifindex;
		rt->wire = r->wire;
		ether_addr_copy(rt->local, xgs_dev_addr(route));
		eth_zero_addr(rt->tag);
	}
	rt->seen = jiffies;
	return rt;
}

/* brnh_lock held: the next hop's destination MAC for a neighbour resolved to r; false while a re-tagged
 * neighbour has no tag */
static bool brnh_dst(struct net_device *route, const u8 *ha, const struct brnh_resolve *r, u8 *dst)
{
	struct brnh_rt *rt;

	if (r->wire < 4096) {
		ether_addr_copy(dst, ha);
		return true;
	}
	rt = brnh_rt_get(route, ha, r);
	if (!rt || is_zero_ether_addr(rt->tag))
		return false;
	ether_addr_copy(dst, rt->tag);
	return true;
}

static void brnh_fill_info(struct fp_nhop_program_info *info, struct net_device *brdev,
			   const struct neighbour *n, const struct brnh_resolve *r, const u8 *dst)
{
	memset(info, 0, sizeof(*info));
	info->nhop_flags = NHOP_FLAG_L3;
	info->mtu = min(brdev->mtu, min(r->port->mtu, r->real->mtu));
	info->oif_index.port_id = xgs_fp_lifindex(r->real);
	info->oif_index.vlan_id = r->vlan_id;
	info->eth_type = (n->ops->family == AF_INET6) ? ETH_P_IPV6 : ETH_P_IP;
	ether_addr_copy(info->src_mac.mac_addr, src_mac_port ? xgs_dev_addr(r->real) : xgs_dev_addr(brdev));
	ether_addr_copy(info->dst_mac.mac_addr, dst);
}

/* caller holds brnh_lock (bh) and the RCU read lock */
static void brnh_entry_release(struct brnh_entry *e, const struct sp2fp_cb_api *cb)
{
	if (cb && cb->sp2fp_delete_nhop) {
		cb->sp2fp_delete_nhop(e->index);
		st_del++;
	}
	e->neigh->fp_nhop.index = NHOP_UNASSIGNED;
	e->neigh->fp_nhop.rev_number = 0;
	list_del(&e->list);
	st_entries--;
	neigh_release(e->neigh);
	kfree(e);
}

/* Caller holds brnh_lock. An unused neighbour stays STALE and the held reference
 * keeps neighbour GC away, so validity alone never frees a full table.
 * Nothing can turn idle before evict_after, so the scan is not per packet. */
static void brnh_evict(const struct sp2fp_cb_api *cb)
{
	struct brnh_entry *e, *old = NULL;
	unsigned long now = jiffies, oldest = now;

	if (time_before(now, evict_after))
		return;
	list_for_each_entry(e, &brnh_list, list) {
		unsigned long used = READ_ONCE(*brnh_stamp(e->neigh));

		if (!old || time_before(used, oldest)) {
			old = e;
			oldest = used;
		}
	}
	if (!old)	/* max_entries=0 */
		return;
	if (time_before(now, oldest + EVICT_IDLE)) {
		evict_after = oldest + EVICT_IDLE;
		return;
	}
	brnh_entry_release(old, cb);
	st_evicted++;
}

/* a neighbour behind a bridge egress: allocate an nhop if it has none. Caller holds the RCU read
 * lock. */
static void brnh_ensure_nhop(struct net_device *brdev, struct neighbour *n)
{
	const struct sp2fp_cb_api *cb;
	struct fp_nhop_program_info info;
	struct brnh_resolve r;
	struct brnh_entry *e;
	u16 idx = NHOP_UNASSIGNED, rev = 0;
	u8 ha[ETH_ALEN], dst[ETH_ALEN];
	bool ok;
	int err;

	if (n->fp_nhop.index != NHOP_UNASSIGNED) {
		/* Per-packet path: avoid dirtying a shared line more than once a tick. */
		if (READ_ONCE(*brnh_stamp(n)) != jiffies)
			WRITE_ONCE(*brnh_stamp(n), jiffies);
		return;
	}
	if (!(READ_ONCE(n->nud_state) & NUD_VALID) || n->dead)
		return;

	ether_addr_copy(ha, n->ha);
	err = brnh_resolve(brdev, ha, 0, &r, BRNH_NEIGH);
	if (err) {
		if (err == -ENOENT)
			st_fdb_miss++;
		else if (err == -ENODEV)
			st_not_capable++;
		else if (err != -EXDEV)
			st_unsupported++;
		return;
	}
	spin_lock_bh(&brnh_lock);
	ok = brnh_dst(brdev, ha, &r, dst);
	spin_unlock_bh(&brnh_lock);
	if (!ok)
		return;

	cb = rcu_dereference(sp2fp_cb_ptr);
	if (!cb || !cb->sp2fp_alloc_nhop_index || !cb->sp2fp_update_nhop || !cb->sp2fp_delete_nhop)
		return;

	brnh_fill_info(&info, brdev, n, &r, dst);

	spin_lock_bh(&brnh_lock);
	if (n->fp_nhop.index != NHOP_UNASSIGNED)		/* another CPU just allocated it */
		goto out_unlock;
	if (st_entries >= max_entries)
		brnh_evict(cb);
	if (st_entries >= max_entries) {
		st_nomem++;
		goto out_unlock;
	}
	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (!e) {
		st_nomem++;
		goto out_unlock;
	}
	if (cb->sp2fp_alloc_nhop_index(&info, &idx, &rev) != SP2FP_RC_NO_ERROR ||
	    idx == NHOP_UNASSIGNED) {
		st_alloc_err++;
		kfree(e);
		goto out_unlock;
	}
	neigh_hold(n);
	e->neigh = n;
	e->info = info;
	ether_addr_copy(e->ha, ha);
	e->port_ifindex = r.port->ifindex;
	e->index = idx;
	e->rev = rev;
	WRITE_ONCE(*brnh_stamp(n), jiffies);
	list_add_tail(&e->list, &brnh_list);
	st_entries++;
	st_alloc++;
	/* write the neighbour last: ip_finish_output2 copies from it into the connection */
	n->fp_nhop.rev_number = rev;
	smp_wmb();
	n->fp_nhop.index = idx;
out_unlock:
	spin_unlock_bh(&brnh_lock);
}

static unsigned int xgs_brnh_hook(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct nf_bridge_info *nf_bridge;
	struct dst_entry *dst;
	struct net_device *out;
	struct neighbour *n;

	if (!READ_ONCE(enable))
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || !ct->ustentry)
		return NF_ACCEPT;

	/* an L2 packet passed through br_netfilter (physoutdev set) is not routed */
	nf_bridge = nf_bridge_info_get(skb);
	if (nf_bridge && nf_bridge->physoutdev)
		return NF_ACCEPT;

	/* sp_connection_offload copies the NPU microflow of a non-TCP packet into the ct only when
	 * !(nf_bridge && pkt_type == HOST). With bridge-nf-call-iptables=1 a routed packet entering
	 * from a bridge port to the bridge MAC carries nf_bridge and is HOST, so the copy never happens
	 * and is_conn_offloadable fails silently. Copy it here; fwdct does TCP. */
	if (nf_bridge && READ_ONCE(copy_mflow) && nf_ct_protonum(ct) != IPPROTO_TCP) {
		struct sp_func_kernel *spapi = READ_ONCE(spk_api);

		if (spapi && spapi->sp_copy_mflow_skb_to_ct_p) {
			spapi->sp_copy_mflow_skb_to_ct_p(skb, ct, CTINFO2DIR(ctinfo));
			st_mflow_copy++;
		}
	}

	if (READ_ONCE(clear_brflags) && !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED)) {
		if (UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGE_DEVIN)) {
			UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_BRIDGE_DEVIN);
			st_cleared++;
		}
		if (UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGE_DEVOUT)) {
			UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_BRIDGE_DEVOUT);
			st_cleared++;
		}
	}

	/* an IPsec bundle's neighbour lookup on the inner packet creates a neighbour for the inner destination
	 * when the outer route has no gateway; the ESP packet's next hop is chosen when it is sent (bondnh) */
	dst = skb_dst(skb);
	if (!dst || dst->xfrm)
		return NF_ACCEPT;
	out = dst->dev;
	if (!out || !brnh_base(out))
		return NF_ACCEPT;

	rcu_read_lock();
	n = dst_neigh_lookup_skb(dst, skb);
	if (n) {
		if (n->dev == out)
			brnh_ensure_nhop(out, n);
		neigh_release(n);
	}
	rcu_read_unlock();
	return NF_ACCEPT;
}

/* brnh_lock held: entries no packet and no next hop has asked for lately */
static void brnh_rt_expire(void)
{
	struct brnh_rt *rt;

	for (rt = brnh_rts; rt < brnh_rts + BRNH_RT_MAX; rt++)
		if (rt->route && time_after(jiffies, rt->seen + BRNH_RT_IDLE))
			memset(rt, 0, sizeof(*rt));
}

static void brnh_gc(struct work_struct *work)
{
	const struct sp2fp_cb_api *cb;
	struct brnh_entry *e, *tmp;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	spin_lock_bh(&brnh_lock);
	list_for_each_entry_safe(e, tmp, &brnh_list, list) {
		struct neighbour *n = e->neigh;
		struct net_device *brdev = n->dev;
		struct brnh_resolve r;
		u8 dst[ETH_ALEN];
		int err;

		if (n->dead || !(READ_ONCE(n->nud_state) & NUD_VALID) ||
		    !ether_addr_equal(n->ha, e->ha) || !brdev ||
		    !brnh_base(brdev)) {
			brnh_entry_release(e, cb);		/* neighbour gone or MAC changed: delete, the next packet rebuilds */
			continue;
		}
		err = brnh_resolve(brdev, e->ha, 0, &r, BRNH_NEIGH);
		if (err == -ENOENT && fdb_miss_keep)
			continue;
		if (err) {
			if (err == -ENOENT)
				st_fdb_miss++;
			brnh_entry_release(e, cb);
			continue;
		}
		if (!brnh_dst(brdev, e->ha, &r, dst)) {
			brnh_entry_release(e, cb);
			continue;
		}
		struct fp_nhop_program_info info;
		brnh_fill_info(&info, brdev, n, &r, dst);
		if (r.port->ifindex != e->port_ifindex || memcmp(&info, &e->info, sizeof(info))) {
			if (cb && cb->sp2fp_update_nhop &&
			    cb->sp2fp_update_nhop(e->index, &info, 1) == SP2FP_RC_NO_ERROR) {
				e->port_ifindex = r.port->ifindex;
				e->info = info;
				st_update++;
			} else {
				st_update_err++;
				brnh_entry_release(e, cb);
			}
		}
	}
	brnh_rt_expire();
	spin_unlock_bh(&brnh_lock);
	rcu_read_unlock();

	schedule_delayed_work(&brnh_gc_work, msecs_to_jiffies(gc_interval_ms ? : 1000));
}

/* The re-tag entries as lines of l3dev's status: the key stands where a device name does and is
 * longer than one. */
void npu_brnh_retag_show(struct seq_file *m)
{
	struct brnh_rt *rt;

	rcu_read_lock();
	spin_lock_bh(&brnh_lock);
	for (rt = brnh_rts; rt < brnh_rts + BRNH_RT_MAX; rt++) {
		struct net_device *port = rt->route ? dev_get_by_index_rcu(&init_net, rt->port) : NULL;
		struct net_device *real = port ? dev_get_by_index_rcu(&init_net, rt->real) : NULL;

		if (real)
			seq_printf(m, "nb-%d-%pm ifindex=%d under=%s real=%s vlan=%u wire=%x bond=0 bridge=0 tag=%pM fam=3 marked=1 fmr=0 neigh=%pM local=%pM\n",
				   rt->route, rt->ha, rt->route, port->name, real->name, rt->wire & 4095, rt->wire,
				   rt->tag, rt->ha, rt->local);
	}
	spin_unlock_bh(&brnh_lock);
	rcu_read_unlock();
}

static struct brnh_rt *brnh_rt_key(const char *key)
{
	u8 ha[ETH_ALEN];
	int route;

	if (sscanf(key, "nb-%d-%2hhx%2hhx%2hhx%2hhx%2hhx%2hhx", &route, &ha[0], &ha[1], &ha[2], &ha[3], &ha[4], &ha[5]) != 7 ||
	    route <= 0)
		return NULL;
	return brnh_rt_find(route, ha);
}

/* npud programmed the adapter context of entry key, member under on wire: its next hops may use tag.
 * -ESTALE: the entry is on another leg by now. */
int npu_brnh_retag_set(const char *key, const char *under, const u8 *tag, u32 wire)
{
	struct net_device *port;
	struct brnh_rt *rt;
	int err = 0;

	rcu_read_lock();
	spin_lock_bh(&brnh_lock);
	rt = brnh_rt_key(key);
	port = rt ? dev_get_by_index_rcu(&init_net, rt->port) : NULL;
	if (!rt)
		err = -ENOENT;
	else if (!port || strcmp(port->name, under) || rt->wire != wire)
		err = -ESTALE;
	else
		ether_addr_copy(rt->tag, tag);
	spin_unlock_bh(&brnh_lock);
	rcu_read_unlock();
	return err;
}

/* The adapter context of entry key (NULL: of every entry) is about to go: its next hops go first. */
void npu_brnh_retag_clear(const char *key)
{
	const struct sp2fp_cb_api *cb;
	struct brnh_entry *e, *tmp;
	struct brnh_rt *rt, *one;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	spin_lock_bh(&brnh_lock);
	one = key ? brnh_rt_key(key) : NULL;
	for (rt = brnh_rts; rt < brnh_rts + BRNH_RT_MAX; rt++)
		if (key ? rt == one : rt->route)
			eth_zero_addr(rt->tag);
	list_for_each_entry_safe(e, tmp, &brnh_list, list)
		if (!ether_addr_equal(e->ha, e->info.dst_mac.mac_addr) &&
		    (!key || (one && e->neigh->dev->ifindex == one->route && ether_addr_equal(e->ha, one->ha))))
			brnh_entry_release(e, cb);
	spin_unlock_bh(&brnh_lock);
	rcu_read_unlock();
}

static void brnh_flush_all(void)
{
	const struct sp2fp_cb_api *cb;
	struct brnh_entry *e, *tmp;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	spin_lock_bh(&brnh_lock);
	list_for_each_entry_safe(e, tmp, &brnh_list, list)
		brnh_entry_release(e, cb);
	spin_unlock_bh(&brnh_lock);
	rcu_read_unlock();
}

static const struct nf_hook_ops xgs_brnh_ops[] = {
	{
		.hook		= xgs_brnh_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_FORWARD,
		.priority	= NF_IP_PRI_FILTER + 2,		/* fwdct is +1 */
	},
	{
		.hook		= xgs_brnh_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_FORWARD,
		.priority	= NF_IP6_PRI_FILTER + 2,
	},
};

static int __net_init xgs_brnh_net_init(struct net *net)
{
	return nf_register_net_hooks(net, xgs_brnh_ops, ARRAY_SIZE(xgs_brnh_ops));
}

static void __net_exit xgs_brnh_net_exit(struct net *net)
{
	nf_unregister_net_hooks(net, xgs_brnh_ops, ARRAY_SIZE(xgs_brnh_ops));
}

static struct pernet_operations xgs_brnh_net_ops = {
	.init = xgs_brnh_net_init,
	.exit = xgs_brnh_net_exit,
};

static int __init xgs_brnh_init(void)
{
	int ret;

	/* offsets verified against the vendor 6.6.116 binaries */
	BUILD_BUG_ON(offsetof(struct nf_conn, ustentry) != 0xb0);
	BUILD_BUG_ON(offsetof(struct ust_entry, data.flags.flags) != 0x78);
	BUILD_BUG_ON(offsetof(struct neighbour, fp_nhop) != 0x84);
	BUILD_BUG_ON(offsetof(struct net_device, priv_flags) != 0xc8);
	BUILD_BUG_ON(offsetof(struct net_device, ifindex) != 0xe0);
	BUILD_BUG_ON(offsetof(struct net_device, mtu) != 0xe8);
	BUILD_BUG_ON(sizeof(struct net_device) != XGS_NDEV_SIZE);
	BUILD_BUG_ON(offsetof(struct net_device, dev_addrs) != 0x2a8);
	BUILD_BUG_ON(offsetof(struct netdev_hw_addr, addr) != 0x28);
	BUILD_BUG_ON(offsetof(struct neighbour, nud_state) != 0x88 || offsetof(struct neighbour, ha) != 0x98 ||
		     offsetof(struct neighbour, ops) != 0x130 || offsetof(struct neighbour, dev) != 0x168);
	BUILD_BUG_ON(offsetof(struct net_bridge_fdb_entry, dst) != 0x8 ||
		     offsetof(struct net_bridge_fdb_entry, flags) != 0x28 ||
		     offsetof(struct net_bridge_fdb_entry, fp_nhop) != 0x50);
	BUILD_BUG_ON(offsetof(struct net_bridge_port, dev) != 0x8);
	/* bridge.ko, 8021q.ko */
	BUILD_BUG_ON(offsetof(struct net_bridge_port, state) != 0x3d);
	BUILD_BUG_ON(offsetof(struct net_bridge_port, flags) != 0x20);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, real_dev) != 0xb0);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, nr_egress_mappings) != 0x24);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, vlan_id) != 0xaa);
	BUILD_BUG_ON(UST_FLAG_BRIDGE_DEVIN != 49 || UST_FLAG_BRIDGE_DEVOUT != 50 || UST_FLAG_BRIDGED != 51);
	BUILD_BUG_ON(NHOP_UNASSIGNED != 65535);

	ret = xgs_abi_selfcheck();
	if (ret)
		return ret;
	INIT_DELAYED_WORK(&brnh_gc_work, brnh_gc);
	ret = register_pernet_subsys(&xgs_brnh_net_ops);
	if (ret)
		return ret;
	if (bridge_capable) {
		ret = register_netdevice_notifier(&brnh_netdev_nb);
		if (ret) {
			unregister_pernet_subsys(&xgs_brnh_net_ops);
			return ret;
		}
		brnh_bridge_poke_all();
	}
	schedule_delayed_work(&brnh_gc_work, msecs_to_jiffies(gc_interval_ms ? : 1000));
	return 0;
}

static void __exit xgs_brnh_exit(void)
{
	unregister_pernet_subsys(&xgs_brnh_net_ops);
	cancel_delayed_work_sync(&brnh_gc_work);
	brnh_flush_all();
	if (bridge_capable) {
		unregister_netdevice_notifier(&brnh_netdev_nb);
		brnh_bridge_restore_all();
	}
}

module_init(xgs_brnh_init);
module_exit(xgs_brnh_exit);

// SPDX-License-Identifier: GPL-2.0
/* bondnh: per-member NPU next hops for bonds and their VLAN, bridge and macvlan uppers.
 * The egress member is selected after routing/NAT as the bond would hash the frame, and its
 * next hop is copied into conntrack; a shared bond next hop is never put in neighbour.fp_nhop.
 * Also serves l2fwd-tracked bridged frames, l3dev WANs on a bond underlay, and macvlans
 * (no vendor next hop). A member is a front port with its own LIF, or an 802.1Q device on one. */
#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/ppp_defs.h>
#include <linux/udp.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/proc_fs.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/workqueue.h>
#include <net/netfilter/nf_conntrack.h>
/* The vendor bridge and upstream bonding headers use the same struct tag. */
#define mac_addr bond_mac_addr
#include <net/bonding.h>
#undef mac_addr
#include "policy.h"
#include <net/dst.h>
#include <net/ipv6_stubs.h>
#include <net/route.h>
#include <net/neighbour.h>
#include <net/net_namespace.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>
#include <net/switchdev.h>
#include <net/xfrm.h>
#include "../npu/npu_core.h"
#include "../xgs_ndev.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Per-flow NPU next-hops for routed bonds, bridges and VLANs");

/* net_device fields of the vendor 6.6.116 kernel: dev_addr, LIF index, offload flags */
#define DEV_MAC(d) (*(const u8 **)((char *)(d) + 0x310))
#define DEV_LIF(d) (*(int *)((char *)(d) + 0x914))
#define DEV_DIS(d) (*((u8 *)(d) + 0x918))
#define DEV_CAP(d) (*((u8 *)(d) + 0x919))
#define MAX_ENTRIES 1024
/* Offloaded flows never select their entry again, so an idle entry may still
 * carry them. Replace it only when full; the delay bounds revocation churn. */
#define EVICT_IDLE (30 * HZ)
#define MAX_DEPTH 8
#define MAX_MEMBERS 16
static LIST_HEAD(entries);
static LIST_HEAD(masters);
static DEFINE_SPINLOCK(table_lock);
static struct delayed_work gc_work;
static unsigned long allocated, deleted, fallback, selected, invalidations, evicted;
module_param(allocated, ulong, 0444);
module_param(deleted, ulong, 0444);
module_param(fallback, ulong, 0444);
module_param(selected, ulong, 0444);
module_param(invalidations, ulong, 0444);
module_param(evicted, ulong, 0444);
static unsigned long bridged;
module_param(bridged, ulong, 0444);
MODULE_PARM_DESC(bridged, "bridged frames given an L2 next-hop");
static unsigned int count;
module_param_named(entries, count, uint, 0444);
static unsigned long generation;
static bool running;
static struct proc_dir_entry *status_file;

/* Exact ordered usable-member snapshot, not a hash with possible collisions.
 * It catches hash-policy/LACP/active-member changes even without notifications. */
struct bond_state {
	int mode, policy, active, count;
	int members[MAX_MEMBERS];
};
struct bond_path {
	struct net_device *nodes[MAX_DEPTH];
	struct net_device *bond, *member, *port;
	struct bond_state state;
	unsigned int depth, mtu;
	u16 vlan;
};
struct entry {
	struct list_head list;
	struct neighbour *neigh;	/* NULL: bridged L2 entry, nodes[0] is the bridge */
	bool l3;			/* neigh is on an l3dev-bound device, nodes[0] its bond underlay */
	struct bond_path path;
	struct fp_nhop_program_info info;
	/* VLAN QoS mapping is part of the output path. */
	u32 priority;
	u16 vid;			/* bridged: the VLAN the frame entered in */
	u16 index, rev;
	unsigned long used;
};
struct master {
	struct list_head list;
	struct net_device *dev;
	int lif;
	u8 cap, dis;
};

/* The front port a bond slave sends on: the slave, or the port its one 802.1Q
 * tag sits on (usfp gives that device the port's LIF). NULL: no member. */
static struct net_device *member_port(struct net_device *slave)
{
	struct net_device *port = xgs_member_lower(slave);

	if (!port || !bondnh_member_supported(DEV_LIF(port), DEV_CAP(port), port->type == ARPHRD_ETHER,
					      is_vlan_dev(port) || netif_is_bond_master(port) ||
						      netif_is_bridge_master(port)))
		return NULL;
	return port == slave || (DEV_CAP(slave) && DEV_LIF(slave) == DEV_LIF(port)) ? port : NULL;
}

static int bond_snapshot(struct net_device *dev, struct bond_state *s)
{
	struct bonding *b = netdev_priv(dev);
	struct bond_up_slave *a;
	struct slave *active, *slave;
	struct list_head *iter;
	unsigned int i;

	memset(s, 0, sizeof(*s));
	s->mode = READ_ONCE(b->params.mode);
	s->policy = READ_ONCE(b->params.xmit_policy);
	if (!bondnh_mode_supported(s->mode))
		return -EOPNOTSUPP;
	active = rcu_dereference(b->curr_active_slave);
	s->active = active ? active->dev->ifindex : 0;
	/* ndo_get_xmit_slave does not implement a user queue_id override. A
	 * configured override must use the real Linux transmit path. */
	bond_for_each_slave_rcu(b, slave, iter)
	{
		struct net_device *port = member_port(slave->dev);

		if (!port)
			return -EXDEV;
		if (READ_ONCE(slave->queue_id))
			return -ENOTSUPP;
		/* A shaper on any member can affect the other direction of a flow. */
		if (DEV_DIS(port) || DEV_DIS(slave->dev))
			return -EACCES;
	}
	if (s->mode == BOND_MODE_ACTIVEBACKUP) {
		if (!active)
			return -ENETDOWN;
		s->members[0] = s->active;
		s->count = 1;
		return 0;
	}
	a = rcu_dereference(b->usable_slaves);
	if (!a || !a->count || a->count > MAX_MEMBERS)
		return -ENETDOWN;
	s->count = a->count;
	for (i = 0; i < a->count; i++)
		s->members[i] = a->arr[i]->dev->ifindex;
	return 0;
}

static int port_supported(struct net_device *dev)
{
	return dev->type == ARPHRD_ETHER &&
	       bondnh_port_supported(DEV_LIF(dev), DEV_CAP(dev), DEV_DIS(dev), netif_running(dev),
				     netif_carrier_ok(dev),
				     netif_is_bond_master(dev) || is_vlan_dev(dev) ||
					 netif_is_bridge_master(dev));
}

/* a bond slave that can send now */
static bool slave_usable(struct net_device *slave)
{
	struct net_device *port = member_port(slave);

	return port && port_supported(port) && netif_running(slave) && netif_carrier_ok(slave);
}

/* The frame the bond hashes: the packet after NAT behind the Ethernet header
 * of this layer, with its tag, and for an l3dev WAN the PPPoE or IPv6 tunnel
 * encapsulation the kernel adds before the bond sees it. */
static struct sk_buff *probe(struct sk_buff *skb, const u8 *src, const u8 *dst, u16 vlan,
			     const struct npu_l3_egress *l3)
{
	struct sk_buff *copy = skb_clone(skb, GFP_ATOMIC);
	__be16 proto = skb->protocol;
	struct ethhdr *eth;

	if (!copy)
		return NULL;
	if (skb_cow_head(copy, ETH_HLEN + sizeof(struct ipv6hdr)))
		goto fail;
	if (l3 && l3->ppp) {
		struct pppoe_hdr *ph;
		__be16 *pp = skb_push(copy, sizeof(*pp));

		*pp = proto == htons(ETH_P_IP) ? htons(PPP_IP) : htons(PPP_IPV6);
		ph = skb_push(copy, sizeof(*ph));
		memset(ph, 0, sizeof(*ph));
		ph->ver = 1;
		ph->type = 1;
		ph->length = htons(copy->len - sizeof(*ph));
		skb_reset_network_header(copy);
		proto = htons(ETH_P_PPP_SES);
	} else if (l3) {
		struct ipv6hdr *h = skb_push(copy, sizeof(*h));

		memset(h, 0, sizeof(*h));
		h->version = 6;
		h->payload_len = htons(copy->len - sizeof(*h));
		h->nexthdr = proto == htons(ETH_P_IP) ? IPPROTO_IPIP : IPPROTO_IPV6;
		h->hop_limit = 64;
		h->saddr = l3->saddr;
		h->daddr = l3->daddr;
		skb_reset_network_header(copy);
		proto = htons(ETH_P_IPV6);
	}
	eth = (struct ethhdr *)skb_push(copy, ETH_HLEN);
	skb_reset_mac_header(copy);
	ether_addr_copy(eth->h_source, src);
	ether_addr_copy(eth->h_dest, dst);
	eth->h_proto = proto;
	copy->protocol = proto;
	copy->encapsulation = 0;
	__vlan_hwaccel_clear_tag(copy);
	if (vlan)
		__vlan_hwaccel_put_tag(copy, htons(ETH_P_8021Q), vlan);
	return copy;
fail:
	kfree_skb(copy);
	return NULL;
}

/* Called under RCU. NULL skb means revalidate an existing entry with its
 * recorded member; the exact bond snapshot is compared by the caller.
 * src is NULL for a routed packet sent by dev, else the source MAC of a frame
 * bridged by dev (bond hashing sees the frame as the bridge sends it), and
 * vid the VLAN it entered the bridge in: the FDB VID on a filtering bridge,
 * the tag the frame keeps on one without. l3 describes an l3dev WAN on dev. */
static int resolve(struct net_device *dev, const u8 *mac, const u8 *src, u16 vid,
		   struct sk_buff *skb, struct net_device *member, u32 priority,
		   struct bond_path *p, const struct npu_l3_egress *l3)
{
	struct sk_buff *copy = NULL;
	unsigned int i;
	int rc = -EOPNOTSUPP;

	memset(p, 0, sizeof(*p));
	p->mtu = dev->mtu;
	while (p->depth < MAX_DEPTH) {
		if (dev_net(dev) != &init_net || !netif_running(dev) || !netif_carrier_ok(dev) ||
		    dev->type != ARPHRD_ETHER)
			goto out;
		p->nodes[p->depth++] = dev;
		p->mtu = min(p->mtu, dev->mtu);
		if (netif_is_macvlan(dev)) {
			struct net_device *low = xgs_macvlan_lower(dev), *up;
			struct list_head *iter;

			/* the routed device itself: the frame leaves with its address */
			if (p->depth != 1 || !low)
				goto out;
			/* macvlan hands a frame for another macvlan of the lower device to it, not to the wire */
			netdev_for_each_upper_dev_rcu(low, up, iter)
				if (ether_addr_equal(DEV_MAC(up), mac))
					goto out;
			dev = low;
			continue;
		}
		if (is_vlan_dev(dev)) {
			/* The hardware next-hop carries one 802.1Q tag, without
			 * per-packet PCP remapping. l3: an l3dev bridge leg (validated by npu_brnh_leg), whose wire
			 * (802.1ad, two tags) the NPU adapter writes; the next hop carries
			 * the outer VID, the member device's over the bridge's. */
			struct net_device *low = vlan_dev_priv(dev)->real_dev;

			/* a bond slave's own tag under a tag the bond already carries: two tags */
			if (((!l3 || p->bond) && (p->vlan || vlan_dev_vlan_proto(dev) != htons(ETH_P_8021Q))) ||
			    (l3 && is_vlan_dev(low)) ||
			    !vlan_dev_vlan_id(dev) || vlan_dev_get_egress_qos_mask(dev, priority))
				goto out;
			p->vlan = vlan_dev_vlan_id(dev);
			dev = low;
			continue;
		}
		if (netif_is_bridge_master(dev)) {
			struct net_bridge_fdb_entry *fdb;
			struct net_bridge_port *bp;
			struct net_device *port;
			struct bridge_vlan_info vi;
			u16 fvid = 0, proto = ETH_P_8021Q;
			/* MST: the per-VLAN state decides, the port state is not used (should_deliver) */
			bool mst = br_mst_enabled(dev);

			if (br_vlan_enabled(dev)) {
				if (br_vlan_get_proto(dev, &proto))
					goto out;
				fvid = p->vlan ?: vid;
				/* routed: the bridge itself must carry the VID (bridged: local 0 is fine) */
				if (!fvid && (br_vlan_get_pvid_rcu(dev, &fvid) || !fvid))
					goto out;
				/* routed: only in a forwarding VLAN of the bridge's own (br_dev_xmit) */
				if (!vid && (br_vlan_get_info_rcu(dev, fvid, &vi) ||
					     !(vi.flags & BRIDGE_VLAN_INFO_BRENTRY) || !npu_brmst_fwd(dev, dev, fvid)))
					goto out;
			} else if (vid) {
				p->vlan = vid;
			}
			fdb = br_fdb_find_rcu(netdev_priv(dev), mac, fvid);
			if (fdb) {
				if (test_bit(BR_FDB_LOCAL, &fdb->flags) || test_bit(BR_FDB_LOCKED, &fdb->flags))
					goto out;
				bp = READ_ONCE(fdb->dst);
				/* The FDB destination lives under RCU; the public STP getter requires RTNL. */
				if (!bp || (!mst && READ_ONCE(bp->state) != BR_STATE_FORWARDING) ||
				    (READ_ONCE(bp->flags) & (BR_ISOLATED | BR_PORT_LOCKED | BR_VLAN_TUNNEL)))
					goto out;
				port = bp->dev;
			} else {
				/* An aged entry is not a move: an l3dev keeps the member it follows, which
				 * npu_brnh_leg checks every second (state, flags) under RTNL. */
				port = l3 && l3->leg ? dev_get_by_index_rcu(&init_net, l3->leg) : NULL;
				if (!port || netdev_master_upper_dev_get_rcu(port) != dev)
					goto out;
			}
			if (fvid) {
				if (br_vlan_get_info_rcu(port, fvid, &vi) || !npu_brmst_fwd(dev, port, fvid))
					goto out;
				p->vlan = (vi.flags & BRIDGE_VLAN_INFO_UNTAGGED) ? 0 : fvid;
				/* the hardware next hop's tag is 802.1Q; an l3dev leg's adapter writes 802.1ad */
				if (p->vlan && proto != ETH_P_8021Q && !l3)
					goto out;
			}
			dev = port;
			continue;
		}
		if (netif_is_bond_master(dev)) {
			/* Nested bonds are not a single hardware scheduling domain. */
			if (p->bond || bond_snapshot(dev, &p->state))
				goto out;
			p->bond = dev;
			if (skb) {
				/* Bond hashing must see the packet after NAT and the tag
				 * present at this layer, not the original ingress tag. */
				copy = probe(skb, src ?: DEV_MAC(p->nodes[0]), l3 ? l3->peer : mac, p->vlan, l3);
				if (!copy)
					goto out;
				member = netdev_get_xmit_slave(dev, copy, false);
				kfree_skb(copy);
				copy = NULL;
			}
			if (!member)
				goto out;
			for (i = 0; i < p->state.count; i++)
				if (p->state.members[i] == member->ifindex)
					break;
			if (i == p->state.count)
				goto out;
			p->member = member;
			dev = member;
			continue;
		}
		if (!port_supported(dev))
			goto out;
		p->port = dev;
		rc = 0;
		break;
	}
out:
	kfree_skb(copy);
	return rc;
}

/* Deleting the vendor next-hop invalidates its revision, including flows
 * which are already in hardware. Never update a shared slot to a new member. */
static void release_entry(struct entry *e, const struct sp2fp_cb_api *cb)
{
	unsigned int i;
	if (cb && cb->sp2fp_delete_nhop)
		cb->sp2fp_delete_nhop(e->index);
	list_del(&e->list);
	if (e->neigh)
		neigh_release(e->neigh);
	for (i = 0; i < e->path.depth; i++)
		dev_put(e->path.nodes[i]);
	kfree(e);
	count--;
	deleted++;
}

static void flush(void)
{
	struct entry *e, *tmp;
	const struct sp2fp_cb_api *cb;
	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	spin_lock_bh(&table_lock);
	generation++;
	invalidations++;
	list_for_each_entry_safe(e, tmp, &entries, list) release_entry(e, cb);
	spin_unlock_bh(&table_lock);
	rcu_read_unlock();
}

static int reset_cache(const char *value, const struct kernel_param *kp)
{
	bool reset;
	int rc = kstrtobool(value, &reset);
	if (rc)
		return rc;
	if (reset)
		flush();
	return 0;
}
static const struct kernel_param_ops reset_ops = {.set = reset_cache};
module_param_cb(resync, &reset_ops, NULL, 0200);

static const char *bond_reason(int rc)
{
	switch (rc) {
	case 0:
		return "eligible";
	case -EXDEV:
		return "member-without-lif";
	case -EACCES:
		return "member-offload-disabled";
	case -ENOTSUPP:
		return "queue-id-override";
	case -EOPNOTSUPP:
		return "bond-mode-not-representable";
	default:
		return "no-usable-member";
	}
}
static int status_show(struct seq_file *s, void *unused)
{
	struct net_device *dev;
	struct entry *e;
	rcu_read_lock();
	seq_printf(s,
		   "stats allocated=%lu deleted=%lu selected=%lu fallback=%lu invalidations=%lu evicted=%lu\n",
		   allocated, deleted, selected, fallback, invalidations, evicted);
	for_each_netdev_rcu(&init_net, dev)
	{
		struct bond_state bs;
		int rc;
		if (!netif_is_bond_master(dev))
			continue;
		rc = bond_snapshot(dev, &bs);
		if (!rc && (!netif_running(dev) || !netif_carrier_ok(dev)))
			rc = -ENETDOWN;
		seq_printf(s, "bond %s ifindex=%d mode=%d policy=%d path=%s reason=%s\n", dev->name,
			   dev->ifindex, bs.mode, bs.policy, rc ? "software" : "npu-candidate",
			   bond_reason(rc));
	}
	spin_lock_bh(&table_lock);
	list_for_each_entry(e, &entries, list) {
		if (e->neigh)
			seq_printf(s, "%s route=%s bond=%s member=%s port=%s vlan=%u eth=%04x index=%u rev=%u dst=%pM\n",
				   e->l3 ? "l3" : "nh", e->neigh->dev->name, e->path.bond ? e->path.bond->name : "-",
				   e->path.member ? e->path.member->name : "-", e->path.port->name, e->path.vlan, e->info.eth_type, e->index, e->rev,
				   e->info.dst_mac.mac_addr);
		else
			seq_printf(s, "l2 bridge=%s bond=%s member=%s port=%s vid=%u vlan=%u index=%u rev=%u dst=%pM\n",
				   e->path.nodes[0]->name, e->path.bond ? e->path.bond->name : "-",
				   e->path.member ? e->path.member->name : "-", e->path.port->name, e->vid,
				   e->path.vlan, e->index, e->rev, e->info.dst_mac.mac_addr);
	}
	spin_unlock_bh(&table_lock);
	rcu_read_unlock();
	return 0;
}

/* nhkeep: the private next hop of every routed neighbour, on the neighbour's own device */
void npu_bondnh_for_each_route(void (*fn)(const struct neighbour *n, u16 index, void *arg), void *arg)
{
	struct entry *e;

	spin_lock_bh(&table_lock);
	list_for_each_entry(e, &entries, list)
		if (e->neigh)
			fn(e->neigh, e->index, arg);
	spin_unlock_bh(&table_lock);
}

static int take(struct neighbour *n, bool l3, const struct bond_path *p,
		const struct fp_nhop_program_info *info, u32 priority, u16 vid, unsigned long gen,
		u16 *index, u16 *rev);

/* The outbound SA an ESP packet is sent under: xfrm_output resets the secpath and puts the SA in it
 * only when the SA's device takes the packet for hardware encryption (sp2fp reads the same entry). */
static struct xfrm_state *out_sa(struct sk_buff *skb)
{
	struct sec_path *sp = skb_sec_path(skb);
	struct xfrm_state *x = sp && sp->len ? sp->xvec[sp->len - 1] : NULL;

	return x && x->xso.dir == XFRM_DEV_OFFLOAD_OUT ? x : NULL;
}

/* A bridge, or its VLAN device, carrying the SA x itself: l3dev puts x on the member the peer is behind */
static bool bridge_sa(const struct xfrm_state *x, struct net_device *dev)
{
	struct net_device *br = is_vlan_dev(dev) ? vlan_dev_priv(dev)->real_dev : dev;

	return x && x->xso.dev == dev && netif_is_bridge_master(br);
}

/* Return -1 to preserve an ordinary next-hop, 0 for software, 1 for a bondnh next-hop: a bond's
 * member, the port under a macvlan, or the port an SA of a bridge is on. x: the packet's outbound SA. */
static int lookup(struct sk_buff *skb, struct net_device *dev, struct xfrm_state *x, u16 *index, u16 *rev)
{
	struct neighbour *n;
	struct bond_path p;
	struct fp_nhop_program_info info = {0};
	struct net_device *sa_slave = NULL;
	unsigned long gen = READ_ONCE(generation);
	int ok = 0;

	if (skb_network_header(skb) != skb->data || skb_vlan_tag_present(skb) ||
	    (skb->protocol != htons(ETH_P_IP) && skb->protocol != htons(ETH_P_IPV6)))
		return 0;
	/* the ESP packet of an SA that dev (a bond, a bridge, a VLAN device of one, a macvlan) carries:
	 * it leaves on the slave, port or lower device the SA is on */
	if (x && x->xso.dev == dev) {
		sa_slave = READ_ONCE(x->xso.real_dev);
		if (!sa_slave || sa_slave == dev)
			return 0;
	}
	n = dst_neigh_lookup_skb(skb_dst(skb), skb);
	if (!n)
		return 0;
	if (n->dev != dev || READ_ONCE(n->dead) || !(READ_ONCE(n->nud_state) & NUD_VALID))
		goto out;
	read_lock_bh(&n->lock);
	ether_addr_copy(info.dst_mac.mac_addr, n->ha);
	read_unlock_bh(&n->lock);
	if (!is_valid_ether_addr(info.dst_mac.mac_addr))
		goto out;
	if (resolve(dev, info.dst_mac.mac_addr, NULL, 0, sa_slave ? NULL : skb, sa_slave, skb->priority, &p, NULL))
		goto out;
	ok = bondnh_route_verdict(!!p.bond, netif_is_macvlan(dev), !!sa_slave, p.port == sa_slave);
	if (ok <= 0)
		goto out;
	ether_addr_copy(info.src_mac.mac_addr, DEV_MAC(dev));
	info.eth_type = ntohs(skb->protocol);
	info.nhop_flags = NHOP_FLAG_L3;
	info.mtu = p.mtu;
	info.oif_index.port_id = DEV_LIF(p.port);
	info.oif_index.vlan_id = p.vlan;
	ok = take(n, false, &p, &info, skb->priority, 0, gen, index, rev);
out:
	neigh_release(n);
	return ok;
}

/* A PPPoE or tunnel WAN that l3dev bound to a bond, or to a bridge whose FDB has
 * the real next hop (peer) behind a bond: its neighbour is the NOARP one per
 * destination; the member is the one the kernel picks for the encapsulated
 * frame. Same return values as lookup(). */
static int l3_lookup(struct sk_buff *skb, struct net_device *dev, struct xfrm_state *x, u16 *index, u16 *rev)
{
	struct net_device *sa_slave = NULL;
	struct npu_l3_egress e;
	struct neighbour *n;
	struct bond_path p;
	unsigned long gen = READ_ONCE(generation);
	int ok = 0;

	if (skb->protocol != htons(ETH_P_IP) && skb->protocol != htons(ETH_P_IPV6))
		return -1;
	if (!npu_l3dev_bond_egress(dev, skb->protocol == htons(ETH_P_IPV6), &e))
		return -1;
	if (skb_network_header(skb) != skb->data)
		return 0;
	/* an ESP packet: it leaves on the slave the SA is on, where l3dev steers the host's frames */
	if (x && (x->xso.dev != dev || !(sa_slave = READ_ONCE(x->xso.real_dev))))
		return 0;
	n = dst_neigh_lookup_skb(skb_dst(skb), skb);
	if (!n)
		return 0;
	if (n->dev != dev || READ_ONCE(n->dead))
		goto out;
	if (resolve(e.under, e.peer, NULL, 0, sa_slave ? NULL : skb, sa_slave, skb->priority, &p, &e) || !p.bond)
		goto out;
	e.info.oif_index.port_id = DEV_LIF(p.port);
	e.info.oif_index.vlan_id = p.vlan;
	ok = take(n, true, &p, &e.info, skb->priority, 0, gen, index, rev);
out:
	neigh_release(n);
	return ok;
}

/* The entry for a resolved path, allocated on first use. Called under RCU. */
static int take(struct neighbour *n, bool l3, const struct bond_path *p,
		const struct fp_nhop_program_info *info, u32 priority, u16 vid, unsigned long gen,
		u16 *index, u16 *rev)
{
	const struct sp2fp_cb_api *cb;
	struct entry *e;
	unsigned int i;
	int ok = 0;

	cb = rcu_dereference(sp2fp_cb_ptr);
	if (!cb || !cb->sp2fp_alloc_nhop_index || !cb->sp2fp_delete_nhop)
		return 0;
	spin_lock_bh(&table_lock);
	/* A notifier may have invalidated the walk before this lock. */
	if (gen != generation)
		goto unlock;
	/* The list is kept in selection order: head is least recently used. */
	list_for_each_entry_reverse(e, &entries, list)
	{
		if (e->neigh == n && e->priority == priority && e->vid == vid &&
		    !memcmp(&e->path, p, sizeof(*p)) && !memcmp(&e->info, info, sizeof(*info))) {
			e->used = jiffies;
			list_move_tail(&e->list, &entries);
			*index = e->index;
			*rev = e->rev;
			ok = 1;
			goto unlock;
		}
	}
	/* An unused neighbour stays STALE and the held reference keeps neighbour GC
	 * away, so validity alone never frees a full table. */
	if (count >= MAX_ENTRIES) {
		e = list_first_entry(&entries, struct entry, list);
		if (time_before(jiffies, e->used + EVICT_IDLE))
			goto unlock;
		release_entry(e, cb);
		evicted++;
	}
	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (!e)
		goto unlock;
	e->index = NHOP_UNASSIGNED;
	if (cb->sp2fp_alloc_nhop_index((struct fp_nhop_program_info *)info, &e->index, &e->rev) !=
		SP2FP_RC_NO_ERROR ||
	    e->index == NHOP_UNASSIGNED) {
		kfree(e);
		goto unlock;
	}
	e->neigh = n;
	if (n)
		neigh_hold(n);
	e->l3 = l3;
	e->path = *p;
	for (i = 0; i < p->depth; i++)
		dev_hold(p->nodes[i]);
	e->info = *info;
	e->priority = priority;
	e->vid = vid;
	e->used = jiffies;
	list_add_tail(&e->list, &entries);
	count++;
	allocated++;
	*index = e->index;
	*rev = e->rev;
	ok = 1;
unlock:
	spin_unlock_bh(&table_lock);
	return ok;
}

/* A bridged frame tracked by l2fwd, in br_handle_frame_finish, where the
 * tag is the ingress VID on a filtering bridge. Same return values as
 * lookup(). The vendor FDB next-hop already describes a port without a tag
 * and an 802.1Q device with its own; the rest is handled here: a bond, or a tag on
 * a port. */
static int l2_lookup(struct sk_buff *skb, u16 *index, u16 *rev)
{
	struct fp_nhop_program_info info = {0};
	unsigned long gen = READ_ONCE(generation);
	struct net_device *br;
	const struct ethhdr *eth;
	struct bond_path p;
	u16 vid = skb_vlan_tag_present(skb) ? skb_vlan_tag_get_id(skb) : 0;

	if (!skb->dev || !(skb->dev->priv_flags & IFF_BRIDGE_PORT) || !skb_mac_header_was_set(skb))
		return -1;
	br = netdev_master_upper_dev_get_rcu(skb->dev);
	if (!br || !netif_is_bridge_master(br) || (vid && skb->vlan_proto != htons(ETH_P_8021Q)))
		return -1;
	eth = eth_hdr(skb);
	if (resolve(br, eth->h_dest, eth->h_source, vid, skb, NULL, skb->priority, &p, NULL))
		return -1;
	if (!p.bond && (!p.vlan || p.depth != 2))
		return -1;
	ether_addr_copy(info.src_mac.mac_addr, DEV_MAC(br));
	ether_addr_copy(info.dst_mac.mac_addr, eth->h_dest);
	info.mtu = p.mtu;
	info.oif_index.port_id = DEV_LIF(p.port);
	info.oif_index.vlan_id = p.vlan;
	return take(NULL, false, &p, &info, skb->priority, vid, gen, index, rev);
}

/* l2fwd: a bond whose bridged flows can get a per-member next-hop */
bool npu_bondnh_bond_ok(struct net_device *dev)
{
	struct bond_state s;

	return READ_ONCE(running) && netif_is_bond_master(dev) && !bond_snapshot(dev, &s);
}

/* The packet of SA x as the l3dev hands it on: outer IP, then the ESP header or the
 * NAT-T UDP header, whose SPI or ports the bond hash reads as layer 4 ports. */
static struct sk_buff *esp_packet(const struct xfrm_state *x)
{
	bool v6 = x->props.family == AF_INET6;
	unsigned int l3 = v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
	unsigned int l4 = x->encap ? sizeof(struct udphdr) : sizeof(struct ip_esp_hdr);
	unsigned int room = ETH_HLEN + VLAN_HLEN + sizeof(struct ipv6hdr) + PPPOE_SES_HLEN;
	struct sk_buff *skb = alloc_skb(room + l3 + l4, GFP_KERNEL);

	if (!skb)
		return NULL;
	skb_reserve(skb, room);
	skb_reset_network_header(skb);
	if (v6) {
		struct ipv6hdr *h = skb_put_zero(skb, l3);

		h->version = 6;
		h->payload_len = htons(l4);
		h->nexthdr = x->encap ? IPPROTO_UDP : IPPROTO_ESP;
		h->hop_limit = 64;
		h->saddr = x->props.saddr.in6;
		h->daddr = x->id.daddr.in6;
	} else {
		struct iphdr *h = skb_put_zero(skb, l3);

		h->version = 4;
		h->ihl = 5;
		h->tot_len = htons(l3 + l4);
		h->ttl = 64;
		h->protocol = x->encap ? IPPROTO_UDP : IPPROTO_ESP;
		h->saddr = x->props.saddr.a4;
		h->daddr = x->id.daddr.a4;
	}
	skb_set_transport_header(skb, l3);
	if (x->encap) {
		struct udphdr *u = skb_put_zero(skb, l4);

		u->source = x->encap->encap_sport;
		u->dest = x->encap->encap_dport;
		u->len = htons(l4);
	} else {
		struct ip_esp_hdr *e = skb_put_zero(skb, l4);

		e->spi = x->id.spi;
	}
	skb->protocol = htons(v6 ? ETH_P_IPV6 : ETH_P_IP);
	return skb;
}

/* The link address of SA x's peer on dev (npu_core.h): where the kernel sends an outbound SA's
 * packets, and where an inbound SA's come from. */
bool npu_bondnh_esp_peer(struct net_device *dev, const struct xfrm_state *x, u8 *mac)
{
	bool in = x->xso.dir == XFRM_DEV_OFFLOAD_IN;
	const xfrm_address_t *peer = in ? &x->props.saddr : &x->id.daddr;
	const xfrm_address_t *local = in ? &x->id.daddr : &x->props.saddr;
	struct dst_entry *dst = NULL;
	struct neighbour *n;
	bool ok = false;

	if (x->props.family == AF_INET6) {
		struct flowi6 fl6 = { .daddr = peer->in6, .saddr = local->in6, .flowi6_proto = IPPROTO_ESP };

		dst = ipv6_stub->ipv6_dst_lookup_flow(&init_net, NULL, &fl6, NULL);
	} else {
		struct rtable *rt = ip_route_output(&init_net, peer->a4, local->a4, 0, 0);

		dst = IS_ERR(rt) ? ERR_CAST(rt) : &rt->dst;
	}
	if (IS_ERR(dst))
		return false;
	n = dst_neigh_lookup(dst, peer);
	if (n) {
		if (n->dev == dev && (READ_ONCE(n->nud_state) & NUD_VALID)) {
			read_lock_bh(&n->lock);
			ether_addr_copy(mac, n->ha);
			read_unlock_bh(&n->lock);
			ok = true;
		}
		neigh_release(n);
	}
	dst_release(dst);
	return ok;
}

/* l3dev, process context: the slaves an SA uses on the bond under its l3dev, on the bond that dev,
 * which carries it itself, is or has its 802.1Q tag on, or on the bond member of the bridge dev is or
 * has its tag on (npu_core.h) */
int npu_bondnh_esp_slaves(struct net_device *dev, const struct xfrm_state *x, struct npu_esp_slaves *s)
{
	struct sk_buff *skb = esp_packet(x);
	struct net_device *base, *cur;
	struct npu_l3_egress e;
	struct bond_path p;
	int rc = -ENODEV, i;
	u8 mac[ETH_ALEN] = {};

	BUILD_BUG_ON(MAX_MEMBERS > NPU_ESP_SLAVES);
	if (!skb)
		return -ENOMEM;
	s->n = 0;
	rcu_read_lock();
	base = xgs_macvlan_lower(dev) ?: dev;
	if (is_vlan_dev(base))
		base = vlan_dev_priv(base)->real_dev;
	if (netif_is_bond_master(base)) {
		bool known = npu_bondnh_esp_peer(dev, x, mac);

		rc = resolve(dev, mac, NULL, 0, skb, NULL, 0, &p, NULL);
		/* No neighbour yet (an SA added before any packet): the hash has no destination address
		 * and any slave serves. An SA that has one keeps it while it sends, rather than move twice. */
		cur = READ_ONCE(x->xso.real_dev);
		if (!rc && !known && cur && npu_bondnh_tx_slave(base, cur) && slave_usable(cur))
			p.member = cur;
	} else if (netif_is_bridge_master(base)) {
		/* the member the bridge FDB has the peer behind */
		if (npu_bondnh_esp_peer(dev, x, mac))
			rc = resolve(dev, mac, NULL, 0, skb, NULL, 0, &p, NULL);
	} else if (npu_l3dev_bond_egress(dev, x->props.family == AF_INET6, &e)) {
		rc = resolve(e.under, e.peer, NULL, 0, skb, NULL, 0, &p, &e);
	}
	if (!rc && !p.bond)
		rc = -ENODEV;	/* the peer moved to a plain bridge port; l3dev follows the leg */
	if (!rc) {
		/* the slave device: an 802.1Q slave sends with its tag and has the port's SA table */
		s->tx = p.member;
		for (i = 0; i < p.state.count; i++) {
			struct net_device *d = dev_get_by_index_rcu(&init_net, p.state.members[i]);

			if (d && slave_usable(d)) {
				dev_hold(d);
				s->rx[s->n++] = d;
			}
		}
	}
	rcu_read_unlock();
	kfree_skb(skb);
	return rc;
}

void npu_bondnh_esp_put(struct npu_esp_slaves *s)
{
	while (s->n)
		dev_put(s->rx[--s->n]);
}

/* l3dev: the port of the inbound SAs of a multi-slave bond (npu_core.h) */
int npu_bondnh_esp_group(struct net_device *bond, struct npu_esp_group *g)
{
	struct bonding *b = netdev_priv(bond);
	struct list_head *iter;
	struct slave *slave;
	int mode = READ_ONCE(b->params.mode);
	unsigned int i;

	g->canon = NULL;
	g->n = 0;
	if (mode != BOND_MODE_ACTIVEBACKUP && mode != BOND_MODE_XOR && mode != BOND_MODE_8023AD)
		return -EOPNOTSUPP;
	bond_for_each_slave_rcu(b, slave, iter) {
		struct net_device *port = member_port(slave->dev);

		if (g->n == NPU_ESP_SLAVES || !port)
			return -EXDEV;
		/* the NPU keys an SA by (SPI, port): two slaves on one port cannot differ in the map */
		for (i = 0; i < (unsigned int)g->n; i++)
			if (g->lif[i] == DEV_LIF(port))
				return -EXDEV;
		if (!g->canon) {
			g->canon = port;
			g->canon_lif = DEV_LIF(port);
		}
		g->vid[g->n] = port == slave->dev ? 0 : vlan_dev_vlan_id(slave->dev);
		g->lif[g->n++] = DEV_LIF(port);
	}
	return g->canon ? 0 : -ENODEV;
}

/* l3dev steer, per frame: the slave an SA is on still sends for the bond */
bool npu_bondnh_tx_slave(const struct net_device *bond, const struct net_device *slave)
{
	struct bonding *b = netdev_priv(bond);
	struct bond_up_slave *a;
	struct slave *active;
	unsigned int i;

	if (READ_ONCE(b->params.mode) == BOND_MODE_ACTIVEBACKUP) {
		active = rcu_dereference(b->curr_active_slave);
		return active && active->dev == slave;
	}
	a = rcu_dereference(b->usable_slaves);
	for (i = 0; a && i < a->count; i++)
		if (a->arr[i]->dev == slave)
			return true;
	return false;
}

/* l3dev: a bond in a mode whose slaves can carry its ESP SAs; *native: bonding gives the bond the
 * ESP features itself (active-backup, bond_setup and bond_option_mode_set) */
bool npu_bondnh_esp_mode(const struct net_device *bond, bool *native)
{
	int mode = READ_ONCE(((struct bonding *)netdev_priv(bond))->params.mode);

	*native = mode == BOND_MODE_ACTIVEBACKUP;
	return bondnh_mode_supported(mode);
}

/* l3dev moved an SA to another slave: offloaded flows of its bundle select their slave again */
void npu_bondnh_invalidate(void)
{
	flush();
}

static int bond_lower(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return netif_is_bond_master(dev);
}

/* brnh owns bridge/VLAN metadata; bondnh owns direct bond uppers and macvlans.
 * Callers hold RTNL for metadata updates or RCU for packet lookup. */
static bool candidate(struct net_device *dev, bool require_bond)
{
	struct netdev_nested_priv priv = {0};
	struct net_device *low = xgs_macvlan_lower(dev);
	unsigned int i;
	int found;

	if (low)
		dev = low;
	for (i = 0; i < MAX_DEPTH && is_vlan_dev(dev); i++)
		dev = vlan_dev_priv(dev)->real_dev;
	if (netif_is_bond_master(dev))
		return true;
	/* a macvlan on a front port or its VLAN device */
	if (low)
		return bondnh_member_supported(DEV_LIF(dev), DEV_CAP(dev), dev->type == ARPHRD_ETHER,
					       is_vlan_dev(dev) || netif_is_bridge_master(dev));
	if (!netif_is_bridge_master(dev))
		return false;
	if (!require_bond)
		return false;
	found = netdev_walk_all_lower_dev_rcu(dev, bond_lower, &priv);
	return found != 0;
}

static int copy_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct sk_buff *skb = (void *)regs->di;
	struct dst_entry *dst = skb_dst(skb);
	enum ip_conntrack_info ctinfo;
	u16 index = NHOP_UNASSIGNED, rev = 0;
	struct xfrm_state *x;
	int rc;

	rcu_read_lock();
	if (!dst) {
		if (!nf_ct_get(skb, &ctinfo) || !skb->dev || dev_net(skb->dev) != &init_net)
			goto out;
		rc = l2_lookup(skb, &index, &rev);
		if (rc < 0)
			goto out;
		if (rc)
			bridged++;
		else
			fallback++;
		regs->si = index;
		regs->dx = rev;
		goto out;
	}
	if (!dst->dev || dev_net(dst->dev) != &init_net)
		goto out;
	x = out_sa(skb);
	if (candidate(dst->dev, true) || bridge_sa(x, dst->dev))
		rc = lookup(skb, dst->dev, x, &index, &rev);
	else if (DEV_LIF(dst->dev) == 127 && dst->dev->type != ARPHRD_ETHER)	/* an l3dev-marked device */
		rc = l3_lookup(skb, dst->dev, x, &index, &rev);
	else
		goto out;
	if (rc < 0)
		goto out;
	if (rc)
		selected++;
	else
		fallback++;
	/* Keep the original callback and all vendor conntrack checks. */
	regs->si = index;
	regs->dx = rev;
out:
	rcu_read_unlock();
	return 0;
}
static struct kprobe copy_probe = {.symbol_name = "sp_nhop_copy_ct", .pre_handler = copy_pre};

/* RTNL protects saved metadata. Bridge masters remain owned by xgs_brnh. */
static void restore(struct master *m)
{
	DEV_CAP(m->dev) = m->cap;
	DEV_DIS(m->dev) = m->dis;
	DEV_LIF(m->dev) = m->lif;
	list_del(&m->list);
	kfree(m);
}
static void mark(struct net_device *dev)
{
	struct master *m;
	list_for_each_entry(m, &masters, list) if (m->dev == dev) return;
	if (dev_net(dev) != &init_net || netif_is_bridge_master(dev) || !candidate(dev, false))
		return;
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m)
		return;
	m->dev = dev;
	m->lif = DEV_LIF(dev);
	m->cap = DEV_CAP(dev);
	m->dis = DEV_DIS(dev);
	DEV_LIF(dev) = 127;
	DEV_DIS(dev) = 1;
	DEV_CAP(dev) = 1;
	list_add(&m->list, &masters);
}
static void restore_all(void)
{
	struct master *m, *tmp;
	rtnl_lock();
	list_for_each_entry_safe(m, tmp, &masters, list) restore(m);
	rtnl_unlock();
}
static int device_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct master *m, *tmp;
	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	if (event == NETDEV_REGISTER || event == NETDEV_UP || event == NETDEV_CHANGEUPPER)
		mark(dev);
	if (event == NETDEV_UNREGISTER) {
		list_for_each_entry_safe(m, tmp, &masters, list) if (m->dev == dev) restore(m);
	}
	switch (event) {
	case NETDEV_CHANGELOWERSTATE:
	case NETDEV_CHANGEUPPER:
	case NETDEV_BONDING_INFO:
	case NETDEV_BONDING_FAILOVER:
	case NETDEV_NOTIFY_PEERS:
	case NETDEV_CHANGEINFODATA:
	case NETDEV_DOWN:
	case NETDEV_UNREGISTER:
	case NETDEV_CHANGE:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEMTU:
	case NETDEV_FEAT_CHANGE:
		flush();
	}
	return NOTIFY_DONE;
}
static struct notifier_block device_nb = {.notifier_call = device_event};

/* Both notifier chains are needed: FDB uses atomic notifications, VLAN/STP
 * can use the blocking chain. Observe only; never claim hardware handling. */
static int switch_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	if (dev_net(dev) == &init_net)
		flush();
	return NOTIFY_DONE;
}
static struct notifier_block switch_nb = {.notifier_call = switch_event};
static struct notifier_block switch_blocking_nb = {.notifier_call = switch_event};

static void gc(struct work_struct *work)
{
	struct entry *e, *tmp;
	const struct sp2fp_cb_api *cb;
	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	spin_lock_bh(&table_lock);
	list_for_each_entry_safe(e, tmp, &entries, list)
	{
		struct neighbour *n = e->neigh;
		struct bond_path p;
		u8 mac[ETH_ALEN];
		if (!n) {
			struct net_device *br = e->path.nodes[0];
			if (!ether_addr_equal(DEV_MAC(br), e->info.src_mac.mac_addr) ||
			    resolve(br, e->info.dst_mac.mac_addr, e->info.src_mac.mac_addr, e->vid, NULL,
				    e->path.member, e->priority, &p, NULL) ||
			    memcmp(&p, &e->path, sizeof(p)) || DEV_LIF(p.port) != e->info.oif_index.port_id)
				release_entry(e, cb);
			continue;
		}
		if (e->l3) {
			struct npu_l3_egress x;

			if (READ_ONCE(n->dead) ||
			    !npu_l3dev_bond_egress(n->dev, e->info.eth_type == ETH_P_IPV6, &x) ||
			    x.under != e->path.nodes[0] ||
			    resolve(x.under, x.peer, NULL, 0, NULL, e->path.member, e->priority, &p, &x) ||
			    memcmp(&p, &e->path, sizeof(p))) {
				release_entry(e, cb);
				continue;
			}
			x.info.oif_index.port_id = DEV_LIF(p.port);
			x.info.oif_index.vlan_id = p.vlan;
			if (memcmp(&x.info, &e->info, sizeof(x.info)))
				release_entry(e, cb);
			continue;
		}
		read_lock_bh(&n->lock);
		ether_addr_copy(mac, n->ha);
		read_unlock_bh(&n->lock);
		if (READ_ONCE(n->dead) || !(READ_ONCE(n->nud_state) & NUD_VALID) ||
		    !ether_addr_equal(mac, e->info.dst_mac.mac_addr) ||
		    !ether_addr_equal(DEV_MAC(n->dev), e->info.src_mac.mac_addr) ||
		    resolve(n->dev, mac, NULL, 0, NULL, e->path.member, e->priority, &p, NULL) ||
		    memcmp(&p, &e->path, sizeof(p)) || DEV_LIF(p.port) != e->info.oif_index.port_id)
			release_entry(e, cb);
	}
	spin_unlock_bh(&table_lock);
	rcu_read_unlock();
	schedule_delayed_work(&gc_work, msecs_to_jiffies(100));
}

static int __init xgs_bondnh_init(void)
{
	struct net_device *dev;
	int err, checked = 0;
	BUILD_BUG_ON(sizeof(struct net_device) != 0x940);
	BUILD_BUG_ON(offsetof(struct bonding, params.mode) != 0x120);
	BUILD_BUG_ON(offsetof(struct bonding, params.xmit_policy) != 0x124);
	BUILD_BUG_ON(offsetof(struct bonding, curr_active_slave) != 8);
	BUILD_BUG_ON(offsetof(struct bonding, usable_slaves) != 32);
	BUILD_BUG_ON(offsetof(struct bonding, all_slaves) != 40);
	BUILD_BUG_ON(offsetof(struct neighbour, fp_nhop) != 0x84);
	BUILD_BUG_ON(offsetof(struct net_bridge_fdb_entry, dst) != 8);
	BUILD_BUG_ON(offsetof(struct net_bridge_fdb_entry, flags) != 0x28);
	BUILD_BUG_ON(offsetof(struct net_bridge_port, dev) != 8);
	/* vendor bridge.ko, 8021q.ko, sp2fp.ko */
	BUILD_BUG_ON(offsetof(struct net_bridge_port, state) != 0x3d);
	BUILD_BUG_ON(offsetof(struct net_bridge_port, flags) != 0x20);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, vlan_id) != 0xaa);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, real_dev) != 0xb0);
	BUILD_BUG_ON(offsetof(struct macvlan_dev, lowerdev) != XGS_MACVLAN_OFF_LOWERDEV);
	BUILD_BUG_ON(offsetof(struct macvlan_dev, mode) != XGS_MACVLAN_OFF_MODE);
	BUILD_BUG_ON(NHOP_UNASSIGNED != 65535);
	rtnl_lock();
	for_each_netdev(&init_net, dev)
	{
		if (!strncmp(dev->name, "Port", 4) && !strchr(dev->name, '.')) {
			/* Enslaving a port or changing its MAC legitimately makes it
			 * different from perm_addr. Validate the address itself. */
			if (!DEV_MAC(dev) || !virt_addr_valid(DEV_MAC(dev)) ||
			    dev->addr_len != ETH_ALEN || !is_valid_ether_addr(DEV_MAC(dev))) {
				rtnl_unlock();
				return -EINVAL;
			}
			checked++;
		}
	}
	rtnl_unlock();
	if (!checked)
		return -ENODEV;
	INIT_DELAYED_WORK(&gc_work, gc);
	err = register_kprobe(&copy_probe);
	if (err)
		return err;
	err = register_netdevice_notifier(&device_nb);
	if (err)
		goto probe_out;
	err = register_switchdev_notifier(&switch_nb);
	if (err)
		goto device_out;
	err = register_switchdev_blocking_notifier(&switch_blocking_nb);
	if (err)
		goto switch_out;
	rtnl_lock();
	for_each_netdev(&init_net, dev) mark(dev);
	rtnl_unlock();
	status_file = proc_create_single("bondnh", 0444, npu_proc_dir, status_show);
	if (!status_file) {
		err = -ENOMEM;
		unregister_switchdev_blocking_notifier(&switch_blocking_nb);
		goto switch_out;
	}
	schedule_delayed_work(&gc_work, msecs_to_jiffies(100));
	WRITE_ONCE(running, true);
	return 0;
switch_out:
	unregister_switchdev_notifier(&switch_nb);
device_out:
	unregister_netdevice_notifier(&device_nb);
probe_out:
	unregister_kprobe(&copy_probe);
	flush();
	restore_all();
	return err;
}
static void __exit xgs_bondnh_exit(void)
{
	WRITE_ONCE(running, false);
	proc_remove(status_file);
	status_file = NULL;
	unregister_kprobe(&copy_probe);
	unregister_switchdev_blocking_notifier(&switch_blocking_nb);
	unregister_switchdev_notifier(&switch_nb);
	unregister_netdevice_notifier(&device_nb);
	cancel_delayed_work_sync(&gc_work);
	flush();
	restore_all();
}
module_init(xgs_bondnh_init);
module_exit(xgs_bondnh_exit);

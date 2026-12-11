// SPDX-License-Identifier: GPL-2.0
/* l2fwd: NPU forwarding of unicast IPv4/IPv6 TCP/UDP flows bridged between two members with NPU
 * LIFs (front port, its 802.1Q VLAN device, or a bond of direct NPU ports). Each (bridge, VLAN) is
 * a conntrack zone; NPU traffic statistics refresh the FDB entries behind offloaded flows. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/if_bridge.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kprobes.h>
#include <linux/xarray.h>
#include <net/net_namespace.h>
#include <net/ip.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/sfos/fastpath/sp_defs.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>	/* br_private.h */
#include <uapi/net/sfos/fastpath/fastpath_defs.h>
#include "../xgs_ndev.h"
#include "../npu/npu_core.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("NPU forwarding of same-bridge unicast IP flows between front ports");

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = mark eligible bridged connections for NPU forwarding (default), 0 = pass through");
static unsigned long seen, marked, judged, refreshed, skip_port, skip_fdb;
module_param(seen, ulong, 0444);
MODULE_PARM_DESC(seen, "tracked bridged packets seen by the judging hook (POST_ROUTING)");
module_param(marked, ulong, 0444);
MODULE_PARM_DESC(marked, "connections marked BRIDGED");
module_param(judged, ulong, 0444);
MODULE_PARM_DESC(judged, "connection directions stamped with a new policy state");
module_param(refreshed, ulong, 0444);
MODULE_PARM_DESC(refreshed, "FDB entry refreshes from NPU traffic statistics");
module_param(skip_port, ulong, 0444);
MODULE_PARM_DESC(skip_port, "tracked packets left to the CPU: egress is not an l2fwd member, would stack a tag, or l2port blocks its VID on a member port");
module_param(skip_fdb, ulong, 0444);
MODULE_PARM_DESC(skip_fdb, "packets left to the CPU: destination has no FDB entry with an NPU next hop");
static unsigned long skip_mac;
module_param(skip_mac, ulong, 0444);
MODULE_PARM_DESC(skip_mac, "packets left to the CPU: the source address is not the one learned on the ingress port (ebtables snat)");
static unsigned long skip_zone;
module_param(skip_zone, ulong, 0444);
MODULE_PARM_DESC(skip_zone, "frames left untracked: more bridges than conntrack zone slots, or no template memory");
static unsigned long skip_nat;
module_param(skip_nat, ulong, 0444);
MODULE_PARM_DESC(skip_nat, "packets left to the CPU: the nat table rewrites the connection's addresses");
static unsigned long skip_hwdom;
module_param(skip_hwdom, ulong, 0444);
MODULE_PARM_DESC(skip_hwdom, "packets left to the CPU: ingress and egress share a switch chip hardware domain (a chip guard trapped the frame)");

/* FDB refresh records, keyed by the direction's next hop index, filled on the CPU path. A lost
 * entry only lets the FDB entry age out. */
#define KEEP_BITS 10
struct l2fwd_keep {
	u16 idx;
	u16 vid;			/* FDB VID of the source entry */
	u16 tag;			/* tag passing a bridge without filtering: its on-demand LIF (in, tag) */
	int br;				/* bridge ifindex */
	int in;
	u8 src[ETH_ALEN];
};
static struct l2fwd_keep keep[1 << KEEP_BITS];

static struct l2fwd_keep *keep_slot(u16 idx)
{
	return &keep[idx & ((1 << KEEP_BITS) - 1)];
}

/* conntrack zone per (bridge, VID): slot << 12 | VID, bridge slots 1..15 (zone 0: routed traffic).
 * Templates are allocated on first use. */
#define ZONE_SLOTS 15
static int zone_br[ZONE_SLOTS];
static DEFINE_SPINLOCK(zone_lock);
static DEFINE_XARRAY(zone_tmpl);

static u16 l2fwd_zone(const struct net_device *br, u16 vid)
{
	struct net_device *d;
	int i, free = -1;

	for (i = 0; i < ZONE_SLOTS; i++)
		if (READ_ONCE(zone_br[i]) == br->ifindex)
			return (i + 1) << 12 | vid;
	spin_lock_bh(&zone_lock);
	for (i = 0; i < ZONE_SLOTS && zone_br[i] != br->ifindex; i++) {
		d = zone_br[i] ? dev_get_by_index_rcu(&init_net, zone_br[i]) : NULL;
		if (free < 0 && (!d || !netif_is_bridge_master(d)))
			free = i;
	}
	if (i == ZONE_SLOTS && free >= 0)
		WRITE_ONCE(zone_br[i = free], br->ifindex);
	spin_unlock_bh(&zone_lock);
	return i < ZONE_SLOTS ? (i + 1) << 12 | vid : 0;
}

static struct nf_conn *l2fwd_tmpl(u16 id)
{
	struct nf_conntrack_zone zone = { .id = id, .dir = NF_CT_DEFAULT_ZONE_DIR };
	struct nf_conn *t = xa_load(&zone_tmpl, id), *old;

	if (t)
		return t;
	t = nf_ct_tmpl_alloc(&init_net, &zone, GFP_ATOMIC);
	if (!t)
		return NULL;
	old = xa_cmpxchg(&zone_tmpl, id, NULL, t, GFP_ATOMIC);
	if (!old)
		return t;
	nf_ct_tmpl_free(t);
	return xa_is_err(old) ? NULL : old;
}

/* the bond under a member, or NULL */
static struct net_device *l2fwd_bond(struct net_device *dev)
{
	dev = xgs_member_lower(dev);
	return dev && netif_is_bond_master(dev) ? dev : NULL;
}

/* a bridge member: a front port, its 802.1Q VLAN device (LIF port+VID), a bond bondnh can pin to a
 * member port, or an 802.1Q VLAN device of such a bond */
static bool l2fwd_member(struct net_device *dev)
{
	struct net_device *low = xgs_member_lower(dev);

	if (!low)
		return false;
	if (netif_is_bond_master(low))
		return npu_bondnh_bond_ok(low);
	return xgs_lif_port(low) && (low == dev || (xgs_fp_capable(dev) && !xgs_fp_offload_disable(dev)));
}

static int l2fwd_hwonly_lower(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return npu_l2port_blocked(dev, *(u16 *)priv->data);
}

/* true if l2port blocks the member's wire VID on its port (bond: on any slave).
 * tag: the 802.1Q tag the frame has on dev itself (0 for untagged). */
static bool l2fwd_hwonly(struct net_device *dev, u16 tag)
{
	u16 vid = is_vlan_dev(dev) ? vlan_dev_vlan_id(dev) : tag;
	struct netdev_nested_priv priv = { .data = &vid };
	struct net_device *low = xgs_member_lower(dev);

	if (!low)
		return true;
	if (!netif_is_bond_master(low))
		return npu_l2port_blocked(low, vid);
	return netdev_walk_all_lower_dev_rcu(low, l2fwd_hwonly_lower, &priv) != 0;
}

static struct net_device *l2fwd_bridge(struct net_device *port)
{
	struct net_device *br;

	if (!l2fwd_member(port))
		return NULL;
	br = netdev_master_upper_dev_get_rcu(port);
	return br && netif_is_bridge_master(br) ? br : NULL;
}

/* The VLAN the bridge forwards the frame in (filtering: tag, else port PVID; the port must carry
 * it). Without filtering a tagged frame is tracked between front ports only. */
static bool l2fwd_vid(struct net_device *in, struct net_device *br, struct sk_buff *skb, u16 *vid, u16 *fdb_vid)
{
	struct bridge_vlan_info vi;
	u16 tag = 0, proto;

	if (skb_vlan_tag_present(skb)) {
		tag = skb_vlan_tag_get_id(skb);
		if (skb->vlan_proto != htons(ETH_P_8021Q) || !tag)
			return false;
	}
	if (!br_vlan_enabled(br)) {
		*vid = tag;
		*fdb_vid = 0;
		return !tag || xgs_lif_port(in);
	}
	if (br_vlan_get_proto(br, &proto) || proto != ETH_P_8021Q)
		return false;
	if (!tag && (br_vlan_get_pvid_rcu(in, &tag) || !tag))
		return false;
	if (br_vlan_get_info_rcu(in, tag, &vi))
		return false;
	*vid = *fdb_vid = tag;
	return true;
}

#define L2FWD_UNTAGGED 0x8000	/* in ext_sfos.vlan_id between the PRE_ROUTING and POST_ROUTING hooks */

/* unfragmented TCP/UDP without IPv6 extension headers, trimmed to the IP length (Ethernet padding) */
static bool l2fwd_ip(struct sk_buff *skb, u8 *pf)
{
	u32 len;

	if (skb->protocol == htons(ETH_P_IP)) {
		const struct iphdr *iph;

		if (!pskb_may_pull(skb, sizeof(*iph)))
			return false;
		iph = ip_hdr(skb);
		len = ntohs(iph->tot_len);
		if (iph->version != 4 || iph->ihl < 5 || len < iph->ihl * 4 || ip_is_fragment(iph) ||
		    (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP))
			return false;
		*pf = NFPROTO_IPV4;
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *h;

		if (!pskb_may_pull(skb, sizeof(*h)))
			return false;
		h = ipv6_hdr(skb);
		len = sizeof(*h) + ntohs(h->payload_len);
		if (h->version != 6 || (h->nexthdr != IPPROTO_TCP && h->nexthdr != IPPROTO_UDP))
			return false;
		*pf = NFPROTO_IPV6;
	} else {
		return false;
	}
	return skb->len >= len && !pskb_trim_rcsum(skb, len);
}

/* Attach a ct only to frames the bridge forwards between two l2fwd ports. */
static unsigned int l2fwd_pre(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct nf_hook_state st = *state;
	struct net_bridge_fdb_entry *fdb;
	struct net_bridge_port *dst;
	struct net_device *br;
	struct nf_conn *tmpl;
	u16 vid, fdb_vid, zone;
	u8 pf;

	if (!READ_ONCE(enable) || skb->pkt_type != PACKET_OTHERHOST)
		return NF_ACCEPT;
	br = l2fwd_bridge(state->in);
	if (!br || !l2fwd_vid(state->in, br, skb, &vid, &fdb_vid))
		return NF_ACCEPT;
	fdb = br_fdb_find_rcu(netdev_priv(br), eth_hdr(skb)->h_dest, fdb_vid);
	dst = fdb ? READ_ONCE(fdb->dst) : NULL;
	if (!dst || test_bit(BR_FDB_LOCAL, &fdb->flags) || !l2fwd_member(dst->dev) ||
	    (vid && !fdb_vid && !xgs_lif_port(dst->dev)) || !l2fwd_ip(skb, &pf))
		return NF_ACCEPT;
	/* a tag passing without filtering: tracked once its on-demand LIF exists, bridged as before until then */
	if (vid && !fdb_vid && !npu_vlif_seen(state->in->ifindex, vid))
		return NF_ACCEPT;
	/* a ct attached here makes the raw table's CT/NOTRACK targets void for the frame */
	if (!npu_brnf_track(br, pf))
		return NF_ACCEPT;
	zone = l2fwd_zone(br, vid);
	tmpl = zone ? l2fwd_tmpl(zone) : NULL;
	if (!tmpl) {
		skip_zone++;
		return NF_ACCEPT;
	}
	/* ext_sfos.vlan_id carries the VID and the untagged flag to l2fwd_hook */
	skb->ext_sfos.vlan_id = vid | (skb_vlan_tag_present(skb) ? 0 : L2FWD_UNTAGGED);
	nf_conntrack_get(&tmpl->ct_general);
	nf_ct_set(skb, tmpl, IP_CT_NEW);
	st.pf = pf;
	return nf_conntrack_in(skb, &st);
}


/* Clear BRIDGED and current_state: the flow is not (re)programmed into the NPU. */
static void l2fwd_unmark(struct nf_conn *ct, enum ip_conntrack_info ctinfo)
{
	if (UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED))
		UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED);
	WRITE_ONCE(ct->ustentry->current_state[CTINFO2DIR(ctinfo)], 0);
}

/* Last bridge hook before the vendor bridge offers the packet to the offload. The ingress port
 * is skb_iif. */
static unsigned int l2fwd_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct net_device *br, *in, *out = state->out;
	struct net_bridge_fdb_entry *fdb, *sfdb;
	struct net_bridge_port *dst, *src;
	const struct ethhdr *eth;
	struct l2fwd_keep *k;
	u16 pol, idx, vid, fdb_vid, etag, itag;
	bool own;

	/* only frames l2fwd_pre tracked: POST_ROUTING also sees the host's own and routed packets
	 * leaving through the bridge */
	if (!skb->ext_sfos.vlan_id)
		return NF_ACCEPT;
	vid = skb->ext_sfos.vlan_id & VLAN_VID_MASK;
	itag = skb->ext_sfos.vlan_id & L2FWD_UNTAGGED ? 0 : vid;
	skb->ext_sfos.vlan_id = 0;
	if (!READ_ONCE(enable))
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || !ct->ustentry)
		return NF_ACCEPT;
	seen++;
	/* DNAT in br_netfilter's PREROUTING pass; SNAT comes after this hook, see l2fwd_nat */
	if (ct->status & IPS_NAT_MASK) {
		l2fwd_unmark(ct, ctinfo);
		skip_nat++;
		return NF_ACCEPT;
	}
	br = netdev_master_upper_dev_get_rcu(out);
	in = dev_get_by_index_rcu(state->net, skb->skb_iif);
	etag = skb_vlan_tag_present(skb) ? skb_vlan_tag_get_id(skb) : 0;
	/* a tag on a VLAN device member would stack */
	if (!br || !netif_is_bridge_master(br) || !in || netdev_master_upper_dev_get_rcu(in) != br ||
	    !l2fwd_member(out) || (etag && is_vlan_dev(out)) || l2fwd_hwonly(in, itag) || l2fwd_hwonly(out, etag)) {
		l2fwd_unmark(ct, ctinfo);
		skip_port++;
		return NF_ACCEPT;
	}
	/* frames between ports of one hardware domain reach the host only when trapped */
	if (npu_hwdom_pair(in, out)) {
		l2fwd_unmark(ct, ctinfo);
		skip_hwdom++;
		return NF_ACCEPT;
	}
	/* The vendor FDB next hop carries no tag on a port: a tagged egress or a bond needs the
	 * bondnh next hop. */
	eth = eth_hdr(skb);
	idx = UST_GET_fp_nhop_index_p(ct, CTINFO2DIR(ctinfo));
	fdb_vid = br_vlan_enabled(br) ? vid : 0;
	fdb = br_fdb_find_rcu(netdev_priv(br), eth->h_dest, fdb_vid);
	dst = fdb ? READ_ONCE(fdb->dst) : NULL;
	own = l2fwd_bond(out) || etag;
	if (!dst || dst->dev != out || idx == NHOP_UNASSIGNED || (own && idx == fdb->fp_nhop.index)) {
		l2fwd_unmark(ct, ctinfo);
		skip_fdb++;
		return NF_ACCEPT;
	}
	/* the NPU sends the frame with the source address it arrived with, which ebtables snat may have
	 * replaced */
	sfdb = br_fdb_find_rcu(netdev_priv(br), eth->h_source, fdb_vid);
	src = sfdb ? READ_ONCE(sfdb->dst) : NULL;
	if (!src || src->dev != in) {
		l2fwd_unmark(ct, ctinfo);
		skip_mac++;
		return NF_ACCEPT;
	}
	k = keep_slot(idx);
	if (k->idx != idx || k->br != br->ifindex || k->vid != fdb_vid || !ether_addr_equal(k->src, eth->h_source)) {
		k->br = br->ifindex;
		k->vid = fdb_vid;
		k->tag = fdb_vid ? 0 : vid;
		k->in = in->ifindex;
		ether_addr_copy(k->src, eth->h_source);
		WRITE_ONCE(k->idx, idx);
	}
	if (!UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED)) {
		UST_SET_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED);
		marked++;
	}
	if (!UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_FORWARD_CT))
		UST_SET_FLAG_ATOMIC(ct, UST_FLAG_FORWARD_CT);
	/* policy state this direction was judged under, as check_update_ct_state does on the IP path */
	pol = npu_sfos_state_num();
	if (pol && READ_ONCE(ct->ustentry->current_state[CTINFO2DIR(ctinfo)]) != pol) {
		WRITE_ONCE(ct->ustentry->current_state[CTINFO2DIR(ctinfo)], pol);
		judged++;
	}
	npu_fwdct_bridged(skb, ct, CTINFO2DIR(ctinfo));
	return NF_ACCEPT;
}

static unsigned int l2fwd_post(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	return nf_conntrack_confirm(skb);
}

/* a source NAT decided in the IP POSTROUTING hooks takes the mark back */
static unsigned int l2fwd_nat(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);

	if (ct && (ct->status & IPS_NAT_MASK) && ct->ustentry && UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED)) {
		l2fwd_unmark(ct, ctinfo);
		skip_nat++;
	}
	return NF_ACCEPT;
}

static const struct nf_hook_ops l2fwd_ops[] = {
	{
		.hook		= l2fwd_pre,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_PRE_ROUTING,
		.priority	= NF_IP_PRI_CONNTRACK,
	}, {
		.hook		= l2fwd_hook,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_POST_ROUTING,
		.priority	= NF_BR_PRI_NAT_SRC + 1,	/* after ebtables nat POSTROUTING */
	}, {
		.hook		= l2fwd_post,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_POST_ROUTING,
		.priority	= NF_IP_PRI_CONNTRACK_CONFIRM,	/* before the vendor bridge offers the packet to the offload */
	}, {
		.hook		= l2fwd_nat,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_NAT_SRC + 1,
	}, {
		.hook		= l2fwd_nat,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_NAT_SRC + 1,
	},
};

/* caller holds the RCU read lock */
static void l2fwd_refresh(u16 idx)
{
	const struct l2fwd_keep *k = keep_slot(idx);
	struct net_bridge_fdb_entry *f;
	struct net_device *dev;
	unsigned long now = jiffies;

	if (READ_ONCE(k->idx) != idx)
		return;
	if (k->tag)
		npu_vlif_seen(k->in, k->tag);
	dev = dev_get_by_index_rcu(&init_net, k->br);
	if (!dev || !netif_is_bridge_master(dev))
		return;
	f = br_fdb_find_rcu(netdev_priv(dev), k->src, k->vid);
	if (!f || test_bit(BR_FDB_LOCAL, &f->flags) || READ_ONCE(f->updated) == now)
		return;
	WRITE_ONCE(f->updated, now);
	WRITE_ONCE(f->used, now);
	refreshed++;
}

/* fp2sp_ct_refresh_acct_pkts(ct, stats[2]); update_tcp_timeout() passes no statistics */
static int refresh_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct nf_conn *ct = (void *)regs->di;
	const struct nf_ct_offload_stats *st = (void *)regs->si;
	int dir;

	if (!st || !ct->ustentry || !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_BRIDGED))
		return 0;
	rcu_read_lock();
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		u16 idx = UST_GET_fp_nhop_index_p(ct, dir);

		if (st[dir].packets && idx != NHOP_UNASSIGNED)
			l2fwd_refresh(idx);
	}
	rcu_read_unlock();
	return 0;
}
static struct kprobe refresh_probe;

static int __init xgs_l2fwd_init(void)
{
	int err;

	BUILD_BUG_ON(offsetof(struct nf_conn, ustentry) != 0xb0);
	BUILD_BUG_ON(offsetof(struct ust_entry, data.flags.flags) != 0x78);
	BUILD_BUG_ON(offsetof(struct ust_entry, spfp_ust.fp_nhop_index_p) != 0xc8);	/* sp2fp sp_nhop_copy_ct */
	BUILD_BUG_ON(offsetof(struct net_bridge_fdb_entry, dst) != 0x8 ||
		     offsetof(struct net_bridge_fdb_entry, flags) != 0x28 ||
		     offsetof(struct net_bridge_fdb_entry, updated) != 0x40 ||
		     offsetof(struct net_bridge_fdb_entry, fp_nhop) != 0x50);	/* vmlinux l2_nhop_handler */
	BUILD_BUG_ON(offsetof(struct ust_entry, current_state) != 0x94);	/* sfos_hooks check_update_ct_state, sp2fp program_microflow */
	BUILD_BUG_ON(UST_FLAG_BRIDGED != 51 || UST_FLAG_FORWARD_CT != 54);
	BUILD_BUG_ON(NHOP_UNASSIGNED != 65535);

	memset(keep, 0, sizeof(keep));
	memset(zone_br, 0, sizeof(zone_br));
	/* register_kprobe fills addr; a restart with addr and symbol_name set is -EINVAL */
	refresh_probe = (struct kprobe){ .symbol_name = "fp2sp_ct_refresh_acct_pkts", .pre_handler = refresh_pre };
	err = register_kprobe(&refresh_probe);
	if (err)
		return err;
	err = nf_register_net_hooks(&init_net, l2fwd_ops, ARRAY_SIZE(l2fwd_ops));
	if (err)
		unregister_kprobe(&refresh_probe);
	return err;
}

static void __exit xgs_l2fwd_exit(void)
{
	struct nf_conn *t;
	unsigned long id;

	nf_unregister_net_hooks(&init_net, l2fwd_ops, ARRAY_SIZE(l2fwd_ops));
	unregister_kprobe(&refresh_probe);
	xa_for_each(&zone_tmpl, id, t)
		nf_ct_put(t);
	xa_destroy(&zone_tmpl);
}

module_init(xgs_l2fwd_init);
module_exit(xgs_l2fwd_exit);

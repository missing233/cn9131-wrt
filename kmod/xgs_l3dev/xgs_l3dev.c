// SPDX-License-Identifier: GPL-2.0
/* l3dev: binds L3 WAN devices (PPPoE, IPv6 tunnels) to an NPU underlay. RX: an rx_handler (on a
 * bridge underlay a bridge PRE_ROUTING hook) moves NPU-decapsulated frames to the l3dev. TX: an NPU
 * nhop per family on the egress neighbour; on a bond underlay bondnh picks the member per flow.
 * Underlays: front port, bond, bridge, their 802.1Q devices, and a macvlan on any of them. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/if_bridge.h>
#include <linux/netfilter_bridge.h>
#include <linux/rtnetlink.h>
#include <linux/workqueue.h>
#include <linux/inet.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <net/ip6_tunnel.h>
#include <linux/tcp.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/rcupdate.h>
#include <linux/mm.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <net/net_namespace.h>
#include <net/dst.h>
#include <net/neighbour.h>
#include <net/arp.h>
#include <net/ndisc.h>
#include <net/addrconf.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include "../npu/npu_core.h"
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/sfos/fastpath/sp_defs.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>	/* fastpath_core.h: sp2fp_cb_ptr, fp_nhop_program_info */
#include "psid.h"
#include "brtag.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("NPU next-hop + ingress device swap for netifd L3 WAN devices (pppoe/ip6tnl) on SFOS 6.6");
MODULE_VERSION("2026.10.31-natleak");

/* net_device offsets: xgs_ndev.h; rx_handler fields are never read directly */
#include "../xgs_ndev.h"

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = active (default); 0 = rx handler passes, no nhop written");


static bool nhop_mtu_underlay;
module_param(nhop_mtu_underlay, bool, 0644);
MODULE_PARM_DESC(nhop_mtu_underlay, "nhop mtu: 0 = l3dev MTU (default), 1 = underlay MTU (shadow-route behaviour)");

static bool any_l3type;
module_param(any_l3type, bool, 0644);
MODULE_PARM_DESC(any_l3type, "allow binding l3devs other than ARPHRD_PPP/TUNNEL6 (default 0)");

static unsigned long st_tag_drop;
module_param_named(stat_tag_drop, st_tag_drop, ulong, 0444);

static unsigned long st_rx_redirect, st_nhop_write, st_fmr_skip, st_bind, st_unbind,
		     st_bind_err, st_auto_unbind, st_nhop_update, st_nhop_update_err, st_leg_set, st_leg_lost,
		     st_lladdr_na;
module_param_named(stat_rx_redirect, st_rx_redirect, ulong, 0444);
module_param_named(stat_nhop_write, st_nhop_write, ulong, 0444);
module_param_named(stat_fmr_skip, st_fmr_skip, ulong, 0444);
module_param_named(stat_bind, st_bind, ulong, 0444);
module_param_named(stat_unbind, st_unbind, ulong, 0444);
module_param_named(stat_bind_err, st_bind_err, ulong, 0444);
module_param_named(stat_auto_unbind, st_auto_unbind, ulong, 0444);
module_param_named(stat_nhop_update, st_nhop_update, ulong, 0444);
module_param_named(stat_nhop_update_err, st_nhop_update_err, ulong, 0444);
module_param_named(stat_leg_set, st_leg_set, ulong, 0444);
module_param_named(stat_leg_lost, st_leg_lost, ulong, 0444);
module_param_named(stat_lladdr_na, st_lladdr_na, ulong, 0444);

#define L3DEV_MAX_PER_UNDER	8
#define L3DEV_MAX_FMR		16
#define L3DEV_HASH_BITS		6

enum { L3_FAM_V4 = 1, L3_FAM_V6 = 2 };

struct l3dev_nhop {
	u16 idx, rev;
	bool ok;
};

struct l3dev_ctx {
	struct hlist_node	hnode;		/* hashed by l3dev ifindex (RCU) */
	struct hlist_node	tnode;		/* bridge underlay: hashed by tag (RCU) */
	struct list_head	list;		/* all bindings (rtnl) */
	struct net_device	*dev;		/* l3dev, reference held */
	struct net_device	*under;		/* U, reference held */
	struct net_device	*real;		/* U's underlying pport (== under when U is not a VLAN, or is on a bridge), reference held */
	struct net_device	*lower;		/* the device U's frames go to the wire on: under a macvlan U, else U; reference held */
	u8			tag[ETH_ALEN];
	u8			peer[ETH_ALEN];	/* bond or bridge underlay: the real next hop MAC (bond hash, FDB lookup) */
	u8			fam;		/* L3_FAM_* bits */
	u16			vlan;		/* the NPU next hop's 802.1Q VID: on a bridge leg its outer VID */
	u32			wire;		/* the tags on the wire (NPU_W_*): a bridge leg's (status only), or the underlay's */
	int			lif;		/* XGS_LIF_NONE on a bond underlay: the member LIF is per flow */
	bool			bond;
	bool			bridge;		/* lif/vlan are those of the member leg, rtnl */
	int			leg;		/* bridge: ifindex of the member the peer is behind, 0 = none */
	bool			leg_bond;	/* bridge: that member is a bond; bondnh picks the slave per flow */
	struct net_device	*legdev;	/* bridge: the leg's port, or its bond; reference held; carries the SAs */
	struct l3dev_nhop	nh[2];		/* [0] IPv4, [1] IPv6 */
	int			s_lif;		/* vendor fields before binding, restored at unbind */
	u8			s_dis, s_cap;
	bool			marked;
	int			nfmr;
	struct { __be32 net, mask; } fmr[L3DEV_MAX_FMR];
	struct xgs_psid		psid;		/* MAP-E port set; len 0 = none */
	u32			gen;		/* binding generation: SAs installed under another one are stale */
	unsigned long		esp_refused;	/* ESP SAs kept in software by the port-set rule */
	const char		*esp_reason;	/* reason of the last refusal (static string) */
	unsigned long		esp_steered;	/* HW-branch ESP frames handed to the underlay */
	unsigned long		rx, tx, fmr_hits;
	struct rcu_head		rcu;
};

struct l3dev_under {
	struct hlist_node	hnode;		/* hashed by U ifindex (RCU) */
	struct list_head	list;
	struct net_device	*dev;		/* reference held */
	int			n;
	struct l3dev_ctx __rcu	*ctx[L3DEV_MAX_PER_UNDER];
	struct rcu_head		rcu;
};

static DEFINE_HASHTABLE(ctx_hash, L3DEV_HASH_BITS);
static unsigned int nctx;		/* binding count (rtnl) */
static u32 l3_bind_gen;		/* last l3dev_ctx.gen handed out (rtnl) */
static DEFINE_HASHTABLE(under_hash, L3DEV_HASH_BITS);
static DEFINE_HASHTABLE(tag_hash, L3DEV_HASH_BITS);
/* tags of the NPU contexts and the front ports they cover, as npud registers them (rtnl, RCU) */
struct l3_tags {
	struct rcu_head rcu;
	struct brtag_set s;
};
static struct l3_tags __rcu *l3_tags;
static bool hooks_on;			/* bridge hooks and receive hooks registered (rtnl) */
static unsigned int nbridge;		/* bridge-underlay bindings (rtnl) */
static struct delayed_work leg_work;
static LIST_HEAD(ctx_list);
static LIST_HEAD(under_list);
/* writers: sysfs and notifiers, under rtnl; readers: RCU */

static struct l3dev_ctx *ctx_lookup(int ifindex)
{
	struct l3dev_ctx *c;

	hash_for_each_possible_rcu(ctx_hash, c, hnode, ifindex)
		if (c->dev->ifindex == ifindex)
			return c;
	return NULL;
}

static struct l3dev_under *under_lookup(int ifindex)
{
	struct l3dev_under *u;

	hash_for_each_possible_rcu(under_hash, u, hnode, ifindex)
		if (u->dev->ifindex == ifindex)
			return u;
	return NULL;
}

static struct l3dev_ctx *tag_lookup(const u8 *tag)
{
	struct l3dev_ctx *c;

	hash_for_each_possible_rcu(tag_hash, c, tnode, ether_addr_to_u64(tag))
		if (ether_addr_equal(c->tag, tag))
			return c;
	return NULL;
}

static struct l3dev_ctx *ctx_by_name(const char *name)
{
	struct l3dev_ctx *c;

	list_for_each_entry(c, &ctx_list, list)
		if (!strcmp(c->dev->name, name))
			return c;
	return NULL;
}

#include "xgs_l3dev_ipsec.h"

static void ctx_mark(struct l3dev_ctx *c)
{
	char *base = (char *)c->dev;

	if (c->marked)
		return;
	c->s_lif = *(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX);
	c->s_dis = base[XGS_NDEV_OFF_OFFLOAD_DIS];
	c->s_cap = base[XGS_NDEV_OFF_FP_CAPABLE];
	*(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX) = XGS_LIF_NONE;
	base[XGS_NDEV_OFF_OFFLOAD_DIS] = 1;
	base[XGS_NDEV_OFF_FP_CAPABLE] = 1;
	c->marked = true;
}

static void ctx_unmark(struct l3dev_ctx *c)
{
	char *base = (char *)c->dev;

	if (!c->marked)
		return;
	*(int *)(base + XGS_NDEV_OFF_FP_LIFINDEX) = c->s_lif;
	base[XGS_NDEV_OFF_OFFLOAD_DIS] = c->s_dis;
	base[XGS_NDEV_OFF_FP_CAPABLE] = c->s_cap;
	c->marked = false;
}

static void ctx_fill_nhop(struct l3dev_ctx *c, int fam, struct fp_nhop_program_info *info)
{
	memset(info, 0, sizeof(*info));
	info->nhop_flags = NHOP_FLAG_L3;
	info->mtu = READ_ONCE(nhop_mtu_underlay) ? c->under->mtu : c->dev->mtu;
	info->oif_index.port_id = c->lif;
	info->oif_index.vlan_id = c->vlan;
	info->eth_type = fam ? ETH_P_IPV6 : ETH_P_IP;
	ether_addr_copy(info->src_mac.mac_addr, xgs_dev_addr(c->under));
	ether_addr_copy(info->dst_mac.mac_addr, c->tag);
}

static int ctx_alloc_nhops(struct l3dev_ctx *c)
{
	const struct sp2fp_cb_api *cb;
	struct fp_nhop_program_info info;
	struct l3dev_nhop nh[2] = {};
	int fam, err = 0;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	if (!cb || !cb->sp2fp_alloc_nhop_index || !cb->sp2fp_update_nhop || !cb->sp2fp_delete_nhop) {
		rcu_read_unlock();
		return -ENXIO;
	}
	for (fam = 0; fam < 2; fam++) {
		u16 idx = NHOP_UNASSIGNED, rev = 0;

		if (!(c->fam & (fam ? L3_FAM_V6 : L3_FAM_V4)))
			continue;
		ctx_fill_nhop(c, fam, &info);
		if (cb->sp2fp_alloc_nhop_index(&info, &idx, &rev) != SP2FP_RC_NO_ERROR || idx == NHOP_UNASSIGNED) {
			err = -EIO;
			break;
		}
		nh[fam] = (struct l3dev_nhop){ .idx = idx, .rev = rev, .ok = true };
	}
	for (fam = 0; fam < 2; fam++) {
		if (!nh[fam].ok)
			continue;
		if (err) {
			cb->sp2fp_delete_nhop(nh[fam].idx);
			continue;
		}
		c->nh[fam].idx = nh[fam].idx;
		c->nh[fam].rev = nh[fam].rev;
		smp_wmb();		/* a bridge context is already visible to the POST_ROUTING hook */
		WRITE_ONCE(c->nh[fam].ok, true);
	}
	rcu_read_unlock();
	return err;
}

/* returns the number of nhops the NPU did not update */
static int ctx_update_nhops(struct l3dev_ctx *c)
{
	const struct sp2fp_cb_api *cb;
	struct fp_nhop_program_info info;
	int fam, bad = 0;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	for (fam = 0; fam < 2; fam++) {
		if (!c->nh[fam].ok)
			continue;
		ctx_fill_nhop(c, fam, &info);
		if (cb && cb->sp2fp_update_nhop &&
		    cb->sp2fp_update_nhop(c->nh[fam].idx, &info, 1) == SP2FP_RC_NO_ERROR) {
			st_nhop_update++;
		} else {
			st_nhop_update_err++;
			bad++;
		}
	}
	rcu_read_unlock();
	return bad;
}

/* clear the indexes written into this device's neighbours (ppp/ip6tnl neighbours are per
 * destination and many: walk, no references) */
struct neigh_reset_arg {
	struct net_device *dev;
	u16 idx[2];
	int n;
};

static void neigh_reset_cb(struct neighbour *n, void *cookie)
{
	struct neigh_reset_arg *a = cookie;
	int i;

	if (n->dev != a->dev)
		return;
	for (i = 0; i < a->n; i++)
		if (n->fp_nhop.index == a->idx[i]) {
			n->fp_nhop.index = NHOP_UNASSIGNED;
			n->fp_nhop.rev_number = 0;
			return;
		}
}

/* Delete the nhops in nh and clear them from the device's neighbours. The POST_ROUTING hook no
 * longer reads them (synchronize_net after unbinding or clearing ok). */
static void nhops_release(struct l3dev_ctx *c, struct l3dev_nhop *nh)
{
	struct neigh_reset_arg a = { .dev = c->dev, .n = 0 };
	const struct sp2fp_cb_api *cb;
	int fam;

	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	for (fam = 0; fam < 2; fam++) {
		if (!nh[fam].ok)
			continue;
		if (cb && cb->sp2fp_delete_nhop)
			cb->sp2fp_delete_nhop(nh[fam].idx);
		a.idx[a.n++] = nh[fam].idx;
		nh[fam].ok = false;
	}
	rcu_read_unlock();
	if (!a.n)
		return;
	neigh_for_each(&arp_tbl, neigh_reset_cb, &a);
	neigh_for_each(&nd_tbl, neigh_reset_cb, &a);
}

static rx_handler_result_t l3dev_rx_handler(struct sk_buff **pskb);

static struct l3dev_under *under_get_or_create(struct net_device *dev)
{
	struct l3dev_under *u = under_lookup(dev->ifindex);
	int err;

	if (u)
		return u;
	u = kzalloc(sizeof(*u), GFP_KERNEL);
	if (!u)
		return ERR_PTR(-ENOMEM);
	err = netdev_rx_handler_register(dev, l3dev_rx_handler, NULL);
	if (err) {
		kfree(u);
		return ERR_PTR(err);	/* -EBUSY: U is already a bridge/bond member etc. */
	}
	dev_hold(dev);
	u->dev = dev;
	list_add_tail(&u->list, &under_list);
	hash_add_rcu(under_hash, &u->hnode, dev->ifindex);
	return u;
}

static void under_put(struct l3dev_under *u)
{
	if (u->n)
		return;
	hash_del_rcu(&u->hnode);
	list_del(&u->list);
	netdev_rx_handler_unregister(u->dev);	/* includes synchronize_net */
	dev_put(u->dev);
	kfree_rcu(u, rcu);
}

static int under_add_ctx(struct l3dev_under *u, struct l3dev_ctx *c)
{
	int i;

	for (i = 0; i < L3DEV_MAX_PER_UNDER; i++)
		if (!rcu_access_pointer(u->ctx[i])) {
			rcu_assign_pointer(u->ctx[i], c);
			u->n++;
			return 0;
		}
	return -ENOSPC;
}

static void under_del_ctx(struct l3dev_under *u, struct l3dev_ctx *c)
{
	int i;

	for (i = 0; i < L3DEV_MAX_PER_UNDER; i++)
		if (rcu_access_pointer(u->ctx[i]) == c) {
			RCU_INIT_POINTER(u->ctx[i], NULL);
			u->n--;
		}
}

static rx_handler_result_t l3dev_rx_handler(struct sk_buff **pskb)
{
	struct sk_buff *skb = *pskb;
	struct l3dev_under *u;
	const struct ethhdr *eh;
	u8 fam;
	int i;

	if (!READ_ONCE(enable))
		return RX_HANDLER_PASS;
	if (skb->protocol == htons(ETH_P_IP))
		fam = L3_FAM_V4;
	else if (skb->protocol == htons(ETH_P_IPV6))
		fam = L3_FAM_V6;
	else
		return RX_HANDLER_PASS;
	if (skb->pkt_type != PACKET_HOST)
		return RX_HANDLER_PASS;
	u = under_lookup(skb->dev->ifindex);
	if (unlikely(!u))
		return RX_HANDLER_PASS;
	if (unlikely(!skb_mac_header_was_set(skb)))
		return RX_HANDLER_PASS;
	eh = eth_hdr(skb);
	for (i = 0; i < L3DEV_MAX_PER_UNDER; i++) {
		struct l3dev_ctx *c = rcu_dereference(u->ctx[i]);

		if (!c || !(c->fam & fam) || !ether_addr_equal(eh->h_source, c->tag))
			continue;
		skb = skb_share_check(skb, GFP_ATOMIC);
		if (unlikely(!skb)) {
			*pskb = NULL;
			return RX_HANDLER_CONSUMED;
		}
		skb->dev = c->dev;
		c->rx++;
		st_rx_redirect++;
		*pskb = skb;
		return RX_HANDLER_ANOTHER;
	}
	return RX_HANDLER_PASS;
}

static bool ctx_fmr_match(const struct l3dev_ctx *c, __be32 daddr)
{
	int i;

	for (i = 0; i < c->nfmr; i++)
		if ((daddr & c->fmr[i].mask) == c->fmr[i].net)
			return true;
	return false;
}

static unsigned int l3dev_post_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct net_device *out = state->out;
	struct l3dev_ctx *c;
	struct dst_entry *dst;
	struct neighbour *n;
	int fam;

	if (!READ_ONCE(enable) || !out)
		return NF_ACCEPT;
	if (xgs_fp_lifindex(out) != XGS_LIF_NONE)	/* fast filter: unmarked devices are not bound */
		return NF_ACCEPT;
	c = ctx_lookup(out->ifindex);
	if (!c || !c->marked)
		return NF_ACCEPT;
	fam = (state->pf == NFPROTO_IPV6);
	if (!fam && c->nfmr && ctx_fmr_match(c, ip_hdr(skb)->daddr)) {
		enum ip_conntrack_info ctinfo;
		struct nf_conn *ct = nf_ct_get(skb, &ctinfo);

		if (ct && ct->ustentry && !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD))
			UST_SET_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
		c->fmr_hits++;
		st_fmr_skip++;
		return NF_ACCEPT;
	}
	if (!READ_ONCE(c->nh[fam].ok))
		return NF_ACCEPT;
	smp_rmb();		/* pairs with ctx_alloc_nhops */
	dst = skb_dst(skb);
	if (!dst)
		return NF_ACCEPT;
	n = dst_neigh_lookup_skb(dst, skb);	/* ppp/ip6tnl: NUD_NOARP neighbour per destination, created if missing */
	if (!n)
		return NF_ACCEPT;
	if (n->dev == out && !n->dead) {
		if (n->fp_nhop.index != c->nh[fam].idx || n->fp_nhop.rev_number != c->nh[fam].rev) {
			n->fp_nhop.rev_number = c->nh[fam].rev;
			smp_wmb();
			n->fp_nhop.index = c->nh[fam].idx;
			st_nhop_write++;
		}
		c->tx++;
	}
	neigh_release(n);
	return NF_ACCEPT;
}

static unsigned int l3dev_br_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);
static unsigned int l3dev_ns_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);

static const struct nf_hook_ops l3dev_hook_ops[] = {
	{ .hook = l3dev_post_hook,  .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP_PRI_LAST },
	{ .hook = l3dev_post_hook,  .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_LAST },
	{ .hook = natleak_pre_hook,  .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP_PRI_FIRST },
	{ .hook = natleak_pre_hook,  .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_FIRST },
	{ .hook = natleak_post_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP_PRI_CONNTRACK_CONFIRM - 1 },
	{ .hook = natleak_post_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_CONNTRACK_CONFIRM - 1 },
};

static unsigned int l3dev_br_out_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);
static int l3_hooks_set(bool want);
static void l3_hooks_sync(void);

/* registered while tags or bindings exist (rtnl): without any, frames pay nothing */
static const struct nf_hook_ops l3dev_br_ops[] = {
	{ .hook = l3dev_br_hook, .pf = NFPROTO_BRIDGE, .hooknum = NF_BR_PRE_ROUTING, .priority = NF_BR_PRI_BRNF - 1 },
	{ .hook = l3dev_br_out_hook, .pf = NFPROTO_BRIDGE, .hooknum = NF_BR_LOCAL_OUT, .priority = NF_BR_PRI_FIRST },
	{ .hook = l3dev_ns_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_LOCAL_IN, .priority = NF_IP6_PRI_LAST },
};

/* bondnh: a bound L3 device on a bond underlay and the frame the kernel sends for it (rcu) */
bool npu_l3dev_bond_egress(const struct net_device *dev, bool v6, struct npu_l3_egress *e)
{
	struct l3dev_ctx *c = ctx_lookup(dev->ifindex);

	/* a bridge binding whose leg is a bond: bondnh walks the bridge FDB from under with peer */
	if (!c || !(c->bond || READ_ONCE(c->leg_bond)) || !(c->fam & (v6 ? L3_FAM_V6 : L3_FAM_V4)))
		return false;
	ctx_fill_nhop(c, v6, &e->info);
	e->under = c->under;
	ether_addr_copy(e->peer, c->peer);
	e->leg = READ_ONCE(c->leg);
	e->ppp = c->dev->type == ARPHRD_PPP;
	if (!e->ppp) {
		const struct ip6_tnl *t = netdev_priv(c->dev);

		e->saddr = t->parms.laddr;
		e->daddr = t->parms.raddr;
	}
	return true;
}

static void ctx_free_rcu(struct rcu_head *h)
{
	struct l3dev_ctx *c = container_of(h, struct l3dev_ctx, rcu);

	dev_put(c->dev);
	dev_put(c->under);
	dev_put(c->real);
	dev_put(c->lower);
	kfree(c);
}

static void ctx_remove(struct l3dev_ctx *c, const char *why)
{
	struct l3dev_under *u = c->bridge ? NULL : under_lookup(c->under->ifindex);

	ASSERT_RTNL();
	/* order: disable TX first (restore vendor fields, delete nhops), then RX */
	ctx_unmark(c);
	hash_del_rcu(&c->hnode);
	if (c->bridge) {
		hash_del_rcu(&c->tnode);
		nbridge--;
	}
	list_del(&c->list);
	nctx--;
	l3_hooks_sync();
	if (u) {
		under_del_ctx(u, c);
		under_put(u);
	}
	l3dev_xfrm_detach(c->dev);
	synchronize_net();			/* hooks and rx_handler no longer reference c */
	nhops_release(c, c->nh);
	if (c->legdev)
		dev_put(c->legdev);
	npu_vinfo("l3dev: unbind %s (under %s, %s)\n", c->dev->name, c->under->name, why);
	call_rcu(&c->rcu, ctx_free_rcu);
}

/* the bridge of a bridge binding: its underlay, or the bridge under it */
static struct net_device *bridge_of(const struct l3dev_ctx *c)
{
	return is_vlan_dev(c->under) ? vlan_dev_priv(c->under)->real_dev : c->under;
}

/* Bridge underlay (rtnl): no leg. The hooks stop using it first; SAs stay on the old port, in
 * software, until the next leg takes them. */
static void ctx_drop_leg(struct l3dev_ctx *c)
{
	struct net_device *old = c->legdev;
	struct l3dev_nhop nh[2];
	int fam;

	memcpy(nh, c->nh, sizeof(nh));
	for (fam = 0; fam < 2; fam++)
		WRITE_ONCE(c->nh[fam].ok, false);
	WRITE_ONCE(c->leg_bond, false);
	WRITE_ONCE(c->legdev, NULL);
	synchronize_net();
	nhops_release(c, nh);
	if (old)
		dev_put(old);
	WRITE_ONCE(c->leg, 0);
	c->lif = XGS_LIF_NONE;
	c->vlan = 0;
	c->wire = 0;
}

/* Bridge underlay (rtnl): point the binding at the member the peer is behind. A port gets the
 * nhops (moved in place while the device stays); a bond gets none, bondnh hashes per flow. A new
 * device takes the SAs (new generation). A failed NPU update drops the leg, the next pass starts
 * over. */
static void ctx_follow_leg(struct l3dev_ctx *c)
{
	struct npu_br_leg leg;
	int err = npu_brnh_leg(c->under, c->peer, c->leg, &leg);
	bool bond = err == -EXDEV, same;

	if (err && !bond) {
		if (c->leg) {
			ctx_drop_leg(c);
			st_leg_lost++;
		}
		return;
	}
	same = c->leg && leg.dev == c->legdev && bond == c->leg_bond;
	if (same && leg.ifindex == c->leg && leg.lif == c->lif && leg.vlan == c->vlan)
		return;
	if (c->leg && !same)
		ctx_drop_leg(c);
	WRITE_ONCE(c->leg, leg.ifindex);
	c->lif = leg.lif;
	WRITE_ONCE(c->vlan, leg.vlan);
	c->wire = leg.wire;
	st_leg_set++;
	if (!same) {
		dev_hold(leg.dev);
		WRITE_ONCE(c->legdev, leg.dev);
		WRITE_ONCE(c->leg_bond, bond);
		c->gen = ++l3_bind_gen;
	}
	if (!bond && ((c->nh[0].ok || c->nh[1].ok) ? ctx_update_nhops(c) : ctx_alloc_nhops(c))) {
		ctx_drop_leg(c);
		return;
	}
	if (!same)
		l3dev_xfrm_refresh(c);
}
/* FDB moves and ageing are not notified to us: follow once a second while bridge bindings exist */
static void l3dev_leg_work(struct work_struct *w)
{
	struct l3dev_ctx *c;

	rtnl_lock();
	list_for_each_entry(c, &ctx_list, list)
		if (c->bridge)
			ctx_follow_leg(c);
	if (nbridge)
		schedule_delayed_work(&leg_work, HZ);
	rtnl_unlock();
}

/* The upper device the bridge delivers a frame entering it on port in to: the bridge itself, or a
 * VLAN device on it (br_handle_frame_finish, br_pass_frame_up, vlan_do_receive). NULL: neither.
 * fvid: the bridge VLAN of the frame when the bridge filters, else 0. */
static struct net_device *br_upper(struct net_device *in, const struct sk_buff *skb, u16 *fvid)
{
	struct net_device *br = netdev_master_upper_dev_get_rcu(in);
	struct bridge_vlan_info vi;
	u16 vid = 0, proto = ETH_P_8021Q;

	*fvid = 0;
	if (!br || !netif_is_bridge_master(br))
		return NULL;
	if (br_vlan_enabled(br) && br_vlan_get_proto(br, &proto))
		return NULL;
	if (skb_vlan_tag_present(skb)) {
		/* without filtering the tag passes up as it came: an 802.1ad device on the bridge takes it */
		if (!br_vlan_enabled(br))
			proto = ntohs(skb->vlan_proto);
		if (skb->vlan_proto != htons(proto))
			return NULL;
		vid = skb_vlan_tag_get_id(skb);
	}
	if (br_vlan_enabled(br)) {
		if (!vid && br_vlan_get_pvid_rcu(in, &vid))
			return NULL;
		/* without a bridge entry the bridge delivers nothing of the VLAN (br_handle_vlan) */
		if (!vid || br_vlan_get_info_rcu(in, vid, &vi) || br_vlan_get_info_rcu(br, vid, &vi) ||
		    !(vi.flags & BRIDGE_VLAN_INFO_BRENTRY))
			return NULL;
		*fvid = vid;
		if (vi.flags & BRIDGE_VLAN_INFO_UNTAGGED)
			return br;
	} else if (!vid) {
		return br;
	}
	return __vlan_find_dev_deep_rcu(br, htons(proto), vid);
}

static const struct brtag_set *l3_tags_rcu(void)
{
	struct l3_tags *t = rcu_dereference(l3_tags);

	return t ? &t->s : NULL;
}

static unsigned int l3_ntags(void)
{
	struct l3_tags *t = rcu_dereference_protected(l3_tags, lockdep_rtnl_is_held());

	return t ? t->s.n : 0;
}

/* rcu */
static bool l3_is_tag(const struct brtag_set *s, const u8 *mac)
{
	return s && brtag_find(s, ether_addr_to_u64(mac)) >= 0;
}

/* rtnl */
static bool l3_tag_registered(const u8 *mac)
{
	struct l3_tags *t = rcu_dereference_protected(l3_tags, lockdep_rtnl_is_held());

	return l3_is_tag(t ? &t->s : NULL, mac);
}

/* a bond whose slaves are all front ports: each slave's receive hook checked the frame (rcu) */
static bool l3_front_bond(struct net_device *d)
{
	struct list_head *iter = &d->adj_list.lower;
	struct net_device *slave;

	if (!netif_is_bond_master(d))
		return false;
	while ((slave = netdev_next_lower_dev_rcu(d, &iter)))
		if (!xgs_lif_port(slave))
			return false;
	return true;
}

/* Receive hook of front ports and bridge ports (brtag.h): a frame from a tag only where the NPU has
 * that tag's context and drops wire frames carrying it. */
static unsigned int l3_rx_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct brtag_set *s;
	struct net_device *d = skb->dev;
	enum brtag_port kind;
	u64 src;

	if (!READ_ONCE(enable) || !skb_mac_header_was_set(skb))
		return NF_ACCEPT;
	s = l3_tags_rcu();
	if (!l3_is_tag(s, eth_hdr(skb)->h_source))
		return NF_ACCEPT;
	while (is_vlan_dev(d))
		d = vlan_dev_priv(d)->real_dev;
	kind = xgs_lif_port(d) ? BRTAG_FRONT : l3_front_bond(d) ? BRTAG_FRONT_BOND : BRTAG_OTHER;
	src = ether_addr_to_u64(eth_hdr(skb)->h_source);
	if (brtag_src_ok(1, kind, kind == BRTAG_FRONT && s && brtag_covers(s, src, d->ifindex)))
		return NF_ACCEPT;
	st_tag_drop++;
	return NF_DROP;
}

struct l3_rx {
	struct list_head list;
	struct net_device *dev;
	struct nf_hook_ops ops;
};
static LIST_HEAD(rx_list);		/* hooked devices (rtnl) */

static struct l3_rx *rx_find(const struct net_device *dev)
{
	struct l3_rx *e;

	list_for_each_entry(e, &rx_list, list)
		if (e->dev == dev)
			return e;
	return NULL;
}

static void rx_unhook(struct l3_rx *e)
{
	nf_unregister_net_hook(dev_net(e->dev), &e->ops);
	list_del(&e->list);
	kfree(e);
}

/* rtnl. netdev-level hooks stay until removed here: the core does not remove them with the device. */
static void rx_sync(struct net_device *dev)
{
	bool eth = dev->type == ARPHRD_ETHER;
	struct l3_rx *e = rx_find(dev);
	int err;

	if (!hooks_on || !eth || !(xgs_lif_port(dev) || netif_is_bridge_port(dev))) {
		if (e)
			rx_unhook(e);
		return;
	}
	if (e)
		return;
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		pr_err("l3dev: %s: receive hook not registered (no memory)\n", dev->name);
		return;
	}
	e->dev = dev;
	e->ops = (struct nf_hook_ops){ .hook = l3_rx_hook, .pf = NFPROTO_NETDEV, .hooknum = NF_NETDEV_INGRESS,
				       .priority = INT_MIN + 1, .dev = dev };
	err = nf_register_net_hook(dev_net(dev), &e->ops);
	if (err) {
		pr_err("l3dev: %s: receive hook not registered (%d)\n", dev->name, err);
		kfree(e);
		return;
	}
	list_add(&e->list, &rx_list);
}

static void rx_sync_all(void)
{
	struct net_device *dev;

	for_each_netdev(&init_net, dev)
		rx_sync(dev);
}

/* rtnl */
static int l3_hooks_set(bool want)
{
	int err;

	if (want == hooks_on)
		return 0;
	if (want) {
		err = nf_register_net_hooks(&init_net, l3dev_br_ops, ARRAY_SIZE(l3dev_br_ops));
		if (err)
			return err;
		hooks_on = true;
		rx_sync_all();
		return 0;
	}
	hooks_on = false;
	rx_sync_all();
	nf_unregister_net_hooks(&init_net, l3dev_br_ops, ARRAY_SIZE(l3dev_br_ops));
	return 0;
}

/* rtnl: after a tag set or binding went away */
static void l3_hooks_sync(void)
{
	l3_hooks_set(l3_ntags() || nctx);
}

/* Bridge ingress, before br_netfilter (brtag.h). A decapsulated frame goes to the l3dev only if the
 * bridge would have delivered it to the bound underlay; every other frame to or from a tag is dropped.
 * The receive hook already refused tag frames from ports the NPU does not cover. Delivered like
 * br_pass_frame_up does. */
static bool br_claimable(const struct l3dev_ctx *c, struct sk_buff *skb, const struct nf_hook_state *state, u16 *vid)
{
	u8 fam = skb->protocol == htons(ETH_P_IP) ? L3_FAM_V4 : skb->protocol == htons(ETH_P_IPV6) ? L3_FAM_V6 : 0;

	return (c->fam & fam) && ether_addr_equal(eth_hdr(skb)->h_dest, xgs_dev_addr(c->under)) &&
	       br_upper(state->in, skb, vid) == c->under;
}

static unsigned int l3dev_br_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct ethhdr *eh = eth_hdr(skb);
	const struct brtag_set *s;
	struct l3dev_ctx *c;
	u16 vid = 0;

	if (!READ_ONCE(enable))
		return NF_ACCEPT;
	s = l3_tags_rcu();
	c = tag_lookup(eh->h_source);
	switch (brtag_verdict(l3_is_tag(s, eh->h_dest), l3_is_tag(s, eh->h_source), c && br_claimable(c, skb, state, &vid))) {
	case BRTAG_BRIDGE:
		return NF_ACCEPT;
	case BRTAG_DROP:
		st_tag_drop++;
		return NF_DROP;
	case BRTAG_CLAIM:
		break;
	}
	/* A filtering bridge applies the port's per-VLAN state after this hook (br_allowed_ingress). Not
	 * forwarding, or no table yet: dropped, never passed on as a decapsulated frame of the bridge. */
	if (vid && !npu_brmst_fwd(bridge_of(c), state->in, vid))
		return NF_DROP;
	__vlan_hwaccel_clear_tag(skb);
	skb->pkt_type = PACKET_HOST;
	skb->dev = c->dev;
	c->rx++;
	st_rx_redirect++;
	netif_receive_skb(skb);
	return NF_STOLEN;
}

/* The host's own frames through a bridge (a neighbour entry a LAN host pointed at a tag): dropped.
 * The ESP steer (l3_steer) sends on the member itself and does not pass here. */
static unsigned int l3dev_br_out_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	if (!READ_ONCE(enable) || !l3_is_tag(l3_tags_rcu(), eth_hdr(skb)->h_dest))
		return NF_ACCEPT;
	st_tag_drop++;
	return NF_DROP;
}

/* A bridge takes frames sent to its members' addresses as its own, and the kernel answers a unicast
 * solicitation without a link-layer address option. A tunnel peer that learned a member's address
 * (the underlay used to be that port) therefore keeps it, and the NPU never decapsulates its frames.
 * Such a solicitation for a bound tunnel's local address is answered with the underlay's address;
 * the kernel's own reply follows. */
static unsigned int l3dev_ns_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct net_device *in = state->in;
	const struct ipv6hdr *ip6 = ipv6_hdr(skb);
	const struct inet6_dev *idev;
	const struct nd_msg *msg;
	struct l3dev_ctx *c;
	int bkt;

	if (ip6->nexthdr != IPPROTO_ICMPV6 || ip6->hop_limit != 255 || ipv6_addr_any(&ip6->saddr) ||
	    !pskb_may_pull(skb, sizeof(*ip6) + sizeof(*msg)))
		return NF_ACCEPT;
	ip6 = ipv6_hdr(skb);
	msg = (const struct nd_msg *)(ip6 + 1);
	if (msg->icmph.icmp6_type != NDISC_NEIGHBOUR_SOLICITATION || msg->icmph.icmp6_code ||
	    is_multicast_ether_addr(eth_hdr(skb)->h_dest) || ether_addr_equal(eth_hdr(skb)->h_dest, xgs_dev_addr(in)))
		return NF_ACCEPT;
	hash_for_each_rcu(ctx_hash, bkt, c, hnode) {
		if (!c->bridge || c->under != in || c->dev->type != ARPHRD_TUNNEL6 ||
		    !ipv6_addr_equal(&((const struct ip6_tnl *)netdev_priv(c->dev))->parms.laddr, &msg->target))
			continue;
		idev = __in6_dev_get(in);
		/* the kernel answers for an address of this device only */
		if (idev && ipv6_stub->ipv6_dev_find(&init_net, &msg->target, in) == in) {
			ipv6_stub->ndisc_send_na(in, &ip6->saddr, &msg->target, READ_ONCE(idev->cnf.forwarding),
						 true, true, true);
			st_lladdr_na++;
		}
		break;
	}
	return NF_ACCEPT;
}

/* wire: the tags of a VLAN underlay on a port (NPU_W_*). Above one 802.1Q tag the NPU adapter re-tags:
 * the next hop and the LIF carry the outer VID (*vlan). usfp_firewall makes the LIF (port, VID) of every
 * VLAN device on a port, whatever its TPID, filtering on that device's address. */
static int resolve_under(struct net_device *under, struct net_device **realp, struct net_device **lowerp, u16 *vlan,
			 u32 *wire, int *lif, bool *bond, bool *bridge)
{
	bool macvlan = netif_is_macvlan(under);
	struct net_device *real;
	u32 code = 0;

	*vlan = 0;
	*wire = 0;
	*bond = false;
	*bridge = false;
	if (under->type != ARPHRD_ETHER || under->addr_len != ETH_ALEN)
		return -EINVAL;
	if (macvlan) {
		/* bondnh marked it; the vendor fields that count are the lower device's */
		under = xgs_macvlan_lower(under);
		if (!under || netif_is_macvlan(under))
			return -EOPNOTSUPP;
	}
	*lowerp = real = under;
	if (is_vlan_dev(under)) {
		/* the direct lower device. vlan_dev_real_dev() walks to the bottom physical port, so it can never
		 * detect VLAN-on-VLAN. */
		real = vlan_dev_priv(under)->real_dev;
		if (!real)
			return -EOPNOTSUPP;
		code = vlan_dev_vlan_id(under) | (vlan_dev_vlan_proto(under) == htons(ETH_P_8021AD) ? NPU_W_OAD : 0);
		if (is_vlan_dev(real)) {
			/* under's tag rides inside its parent's, whose LIF takes the frames sent to under */
			if (!ether_addr_equal(xgs_dev_addr(under), xgs_dev_addr(real)))
				return -EOPNOTSUPP;
			code = (code & 4095) << 13 | (code & NPU_W_OAD ? NPU_W_IAD : 0) | vlan_dev_vlan_id(real) |
			       (vlan_dev_vlan_proto(real) == htons(ETH_P_8021AD) ? NPU_W_OAD : 0);
			real = vlan_dev_priv(real)->real_dev;
			/* two tags only straight on a port */
			if (!real || is_vlan_dev(real) || netif_is_bond_master(real) || netif_is_bridge_master(real))
				return -EOPNOTSUPP;
		}
		/* bondnh's member next hops carry one 802.1Q tag, and so does the next hop of a macvlan */
		if (code > 4095 && (macvlan || netif_is_bond_master(real)))
			return -EOPNOTSUPP;
		*vlan = code & 4095;
	}
	/* bondnh owns the bond's vendor fields; the members decide the LIF per flow */
	if (netif_is_bond_master(real)) {
		if (!npu_bondnh_bond_ok(real))
			return -ENODEV;
		*lif = XGS_LIF_NONE;
		*realp = real;
		*bond = true;
		return 0;
	}
	/* the leg follows the bridge FDB */
	if (netif_is_bridge_master(real)) {
		if (macvlan)
			return -EOPNOTSUPP;	/* its frames do not pass the bridge's forwarding */
		*vlan = 0;
		*lif = XGS_LIF_NONE;
		*realp = under;
		*bridge = true;
		return 0;
	}
	/* usfp_firewall gives 802.1ad and stacked VLAN devices no LIF of their own (0112): a re-tagged
	 * underlay's next hop is the port's LIF and the devices' flags are not used */
	if (!xgs_fp_capable(real) || xgs_fp_offload_disable(real) ||
	    (code < 4096 && (!xgs_fp_capable(under) || xgs_fp_offload_disable(under))))
		return -ENODEV;
	*lif = xgs_fp_lifindex(real);
	if (*lif < 0 || *lif >= XGS_LIF_NONE)
		return -ENODEV;
	*realp = real;
	*wire = code;
	return 0;
}

static int do_bind(const char *l3name, const char *uname, const u8 *tag, const u8 *peer, u8 fam, int nfmr,
		   const __be32 *fmr_net, const __be32 *fmr_mask, const struct xgs_psid *psid, u32 want_wire)
{
	struct net_device *dev, *under, *real, *lower;
	struct l3dev_ctx *c;
	struct l3dev_under *u;
	u16 vlan;
	u32 wire;
	int lif, err, i;
	bool bond, bridge;

	ASSERT_RTNL();
	dev = __dev_get_by_name(&init_net, l3name);
	under = __dev_get_by_name(&init_net, uname);
	if (!dev || !under)
		return -ENODEV;
	if (dev == under)
		return -EINVAL;
	if (ctx_lookup(dev->ifindex))
		return -EEXIST;
	if (!(dev->flags & IFF_UP))
		return -ENETDOWN;
	if (!any_l3type && dev->type != ARPHRD_PPP && dev->type != ARPHRD_TUNNEL6)
		return -EPROTOTYPE;
	if (xgs_fp_capable(dev) || xgs_fp_lifindex(dev) == XGS_LIF_NONE)
		return -EBUSY;				/* already a LIF device, or a bridge marked by brnh */
	if (is_multicast_ether_addr(tag) || is_zero_ether_addr(tag))
		return -EINVAL;
	err = resolve_under(under, &real, &lower, &vlan, &wire, &lif, &bond, &bridge);
	if (err)
		return err;
	/* the adapter context re-tags to the wire npud read: another one would send into another VLAN */
	if (wire > 4095 && wire != want_wire)
		return -EOPNOTSUPP;
	if (ether_addr_equal(tag, xgs_dev_addr(real)) || ether_addr_equal(tag, xgs_dev_addr(under)))
		return -EINVAL;
	/* the bond hash sees the frame as sent: encapsulated, to the real next hop */
	if (bond && (!peer || (dev->type != ARPHRD_PPP && dev->type != ARPHRD_TUNNEL6)))
		return -EINVAL;
	/* the leg is where the bridge FDB has the real next hop */
	if (bridge && !peer)
		return -EINVAL;
	/* npud registers a context's tag before programming it: an unregistered one has no NPU context
	 * that drops it on the wire, so nothing could be claimed safely */
	if (!l3_tag_registered(tag))
		return -ENOENT;
	/* bridge frames are claimed by tag alone */
	if (bridge && tag_lookup(tag))
		return -EEXIST;

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;
	dev_hold(dev);  c->dev = dev;
	dev_hold(under); c->under = under;
	dev_hold(real);  c->real = real;
	dev_hold(lower); c->lower = lower;
	ether_addr_copy(c->tag, tag);
	if (bond || bridge)
		ether_addr_copy(c->peer, peer);
	c->bond = bond;
	c->bridge = bridge;
	c->fam = fam;
	c->vlan = vlan;
	c->wire = wire;
	c->lif = lif;
	c->nfmr = nfmr;
	for (i = 0; i < nfmr; i++) {
		c->fmr[i].net = fmr_net[i] & fmr_mask[i];
		c->fmr[i].mask = fmr_mask[i];
	}
	c->psid = *psid;
	c->esp_reason = "none";
	c->gen = ++l3_bind_gen;

	err = l3_hooks_set(true);
	if (err)
		goto err_free;
	if (!bridge) {
		u = under_get_or_create(under);
		if (IS_ERR(u)) {
			err = PTR_ERR(u);
			goto err_free;
		}
		err = under_add_ctx(u, c);
		if (err) {
			under_put(u);
			goto err_free;
		}
		err = bond ? 0 : ctx_alloc_nhops(c);	/* NPU first: without an nhop no kernel state changes */
		if (err) {
			under_del_ctx(u, c);
			under_put(u);
			goto err_free;
		}
	}
	list_add_tail(&c->list, &ctx_list);
	hash_add_rcu(ctx_hash, &c->hnode, dev->ifindex);
	nctx++;
	ctx_mark(c);
	if (bridge) {
		hash_add_rcu(tag_hash, &c->tnode, ether_addr_to_u64(tag));
		if (!nbridge++)
			schedule_delayed_work(&leg_work, HZ);
		ctx_follow_leg(c);
	}
	st_bind++;
	npu_vinfo("l3dev: bind %s -> %s (real %s lif %d vlan %u bond %u bridge %u) tag %pM fam %u nhop4 %u nhop6 %u fmr %d psid %u/%u/%u\n",
		dev->name, under->name, real->name, c->lif, c->vlan, bond, bridge, tag, fam,
		c->nh[0].ok ? c->nh[0].idx : NHOP_UNASSIGNED, c->nh[1].ok ? c->nh[1].idx : NHOP_UNASSIGNED, nfmr,
		psid->off, psid->len, psid->psid);
	l3dev_xfrm_attach(dev);
	l3dev_xfrm_refresh(c);
	return 0;
err_free:
	l3_hooks_sync();
	dev_put(dev); dev_put(under); dev_put(real); dev_put(lower);
	kfree(c);
	return err;
}

static void unbind_all(const char *why)
{
	struct l3dev_ctx *c, *tmp;

	list_for_each_entry_safe(c, tmp, &ctx_list, list)
		ctx_remove(c, why);
}

/* The member a bridge binding sends to, or the device under it, changed: follow once this event is
 * done. An unregistering one is let go here, the binding holds it. */
static void leg_event(struct net_device *dev, unsigned long event)
{
	struct l3dev_ctx *c;

	list_for_each_entry(c, &ctx_list, list) {
		if (!c->bridge || (c->leg != dev->ifindex && c->legdev != dev))
			continue;
		if (event == NETDEV_UNREGISTER)
			ctx_drop_leg(c);
		else
			mod_delayed_work(system_wq, &leg_work, 0);
	}
}

static void unbind_under(struct net_device *dev, const char *why)
{
	struct l3dev_ctx *c, *tmp;

	list_for_each_entry_safe(c, tmp, &ctx_list, list)
		if (c->under == dev) {
			st_auto_unbind++;
			ctx_remove(c, why);
		}
}

static int l3dev_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct l3dev_ctx *c;

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	if (nbridge && (event == NETDEV_GOING_DOWN || event == NETDEV_UNREGISTER || event == NETDEV_CHANGE ||
			event == NETDEV_CHANGEUPPER))
		leg_event(dev, event);
	if (event == NETDEV_UNREGISTER) {
		struct l3_rx *e = rx_find(dev);

		if (e)
			rx_unhook(e);
	} else if (event == NETDEV_REGISTER || event == NETDEV_UP || event == NETDEV_CHANGE || event == NETDEV_CHANGEUPPER) {
		rx_sync(dev);
	}
	if (event == NETDEV_REGISTER || event == NETDEV_UP)
		l3_direct_attach(dev);
	else if (event == NETDEV_FEAT_CHANGE && l3_direct(dev))
		l3_direct_features(dev);
	switch (event) {
	case NETDEV_GOING_DOWN:
	case NETDEV_UNREGISTER:
		if (event == NETDEV_UNREGISTER)
			l3dev_xfrm_teardown(dev);	/* SAs on this l3dev, or carried by this underlay */
		c = ctx_lookup(dev->ifindex);
		if (c) {
			st_auto_unbind++;
			ctx_remove(c, event == NETDEV_UNREGISTER ? "l3dev unregister" : "l3dev going down");
		}
		unbind_under(dev, event == NETDEV_UNREGISTER ? "underlay unregister" : "underlay going down");
		break;
	case NETDEV_JOIN:
		/* br_add_if sends it just before it registers its own rx_handler: a binding left on the
		 * new port makes the join fail with -EBUSY, and netifd gives the member up */
		unbind_under(dev, "underlay joins a bridge");
		break;
	case NETDEV_CHANGEMTU:
		c = ctx_lookup(dev->ifindex);
		if (c && !nhop_mtu_underlay)
			ctx_update_nhops(c);
		break;
	case NETDEV_CHANGEADDR:
		list_for_each_entry(c, &ctx_list, list)
			if (c->real == dev || c->under == dev)
				ctx_update_nhops(c);
		break;
	}
	return NOTIFY_DONE;
}

/* priority below the default 0: runs after the USFP/sp2fp handlers that set fp fields on VLAN
 * devices */
static struct notifier_block l3dev_netdev_nb = { .notifier_call = l3dev_netdev_event, .priority = -100 };

static struct kobject *l3dev_kobj;

static int parse_mac(const char *s, u8 *mac)
{
	unsigned int v[ETH_ALEN];
	int i;

	if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != ETH_ALEN)
		return -EINVAL;
	for (i = 0; i < ETH_ALEN; i++) {
		if (v[i] > 255)
			return -EINVAL;
		mac[i] = v[i];
	}
	return 0;
}

static ssize_t bind_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	char *s, *p, *tok, *l3name, *uname, *tagstr, *famstr;
	u8 tag[ETH_ALEN], peer[ETH_ALEN], fam = 0;
	bool have_peer = false;
	__be32 fnet[L3DEV_MAX_FMR], fmask[L3DEV_MAX_FMR];
	struct xgs_psid psid = {};
	u32 wire = 0;
	int nfmr = 0, err;

	s = kstrndup(buf, count, GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	p = strim(s);
	l3name = strsep(&p, " \t");
	uname = p ? strsep(&p, " \t") : NULL;
	tagstr = p ? strsep(&p, " \t") : NULL;
	famstr = p ? strsep(&p, " \t") : NULL;
	if (!l3name || !uname || !tagstr || !famstr || !*l3name || !*uname) {
		err = -EINVAL;
		goto out;
	}
	if (parse_mac(tagstr, tag)) {
		err = -EINVAL;
		goto out;
	}
	if (!strcmp(famstr, "4"))
		fam = L3_FAM_V4;
	else if (!strcmp(famstr, "6"))
		fam = L3_FAM_V6;
	else if (!strcmp(famstr, "46") || !strcmp(famstr, "64"))
		fam = L3_FAM_V4 | L3_FAM_V6;
	else {
		err = -EINVAL;
		goto out;
	}
	while (p && (tok = strsep(&p, " \t")) != NULL) {
		const char *end;
		char *slash;
		unsigned int plen;
		u8 a[4];

		if (!*tok)
			continue;
		if (!strcmp(tok, "fmr"))
			continue;
		if (!strcmp(tok, "peer")) {
			tok = p ? strsep(&p, " \t") : NULL;
			if (!tok || parse_mac(tok, peer) || !is_valid_ether_addr(peer)) {
				err = -EINVAL;
				goto out;
			}
			have_peer = true;
			continue;
		}
		if (!strcmp(tok, "wire")) {
			tok = p ? strsep(&p, " \t") : NULL;
			if (!tok || kstrtou32(tok, 16, &wire)) {
				err = -EINVAL;
				goto out;
			}
			continue;
		}
		if (!strcmp(tok, "psid")) {
			unsigned int off, len, id;

			tok = p ? strsep(&p, " \t") : NULL;
			if (!tok || sscanf(tok, "%u/%u/%u", &off, &len, &id) != 3 || !xgs_psid_valid(off, len, id)) {
				err = -EINVAL;
				goto out;
			}
			psid.off = off;
			psid.len = len;
			psid.psid = id;
			continue;
		}
		if (nfmr >= L3DEV_MAX_FMR) {
			err = -ENOSPC;
			goto out;
		}
		slash = strchr(tok, '/');
		if (!slash) {
			err = -EINVAL;
			goto out;
		}
		*slash = 0;
		if (!in4_pton(tok, -1, a, -1, &end) || kstrtouint(slash + 1, 10, &plen) || plen > 32) {
			err = -EINVAL;
			goto out;
		}
		fmask[nfmr] = plen ? htonl(~0u << (32 - plen)) : 0;
		memcpy(&fnet[nfmr], a, 4);
		nfmr++;
	}
	/* longer than a device name: a re-tagged bridge neighbour of brnh */
	if (strlen(l3name) >= IFNAMSIZ) {
		err = is_valid_ether_addr(tag) ? npu_brnh_retag_set(l3name, uname, tag, wire) : -EINVAL;
		goto out;
	}
	rtnl_lock();
	err = do_bind(l3name, uname, tag, have_peer ? peer : NULL, fam, nfmr, fnet, fmask, &psid, wire);
	rtnl_unlock();
	if (err) {
		st_bind_err++;
		npu_vinfo("l3dev: bind %s -> %s refused (%d)\n", l3name, uname, err);
	}
out:
	kfree(s);
	return err ? err : count;
}

static ssize_t unbind_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	char name[2 * IFNAMSIZ];	/* a device name or a brnh re-tag key, and the writer's newline */
	struct l3dev_ctx *c;
	int err = 0;

	if (count >= sizeof(name))
		return -EINVAL;
	strscpy(name, buf, sizeof(name));
	strim(name);
	if (strlen(name) >= IFNAMSIZ) {
		npu_brnh_retag_clear(name);
		return count;
	}
	rtnl_lock();
	if (!strcmp(name, "all")) {
		unbind_all("sysfs unbind all");
		npu_brnh_retag_clear(NULL);
	} else {
		c = ctx_by_name(name);
		if (c) {
			st_unbind++;
			ctx_remove(c, "sysfs unbind");
		} else {
			err = -ENOENT;
		}
	}
	rtnl_unlock();
	return err ? err : count;
}

/* tags: the whole set, "<tag>[@<front port>] ..." (one token per tag and covered port); empty clears.
 * npud writes it before an NPU context exists (no port), after it is programmed (its ports), and
 * after it is gone; bindings coming and going do not change it. */
static ssize_t tags_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	struct l3_tags *nt, *old;
	char *s, *p, *tok, *at;
	u8 mac[ETH_ALEN];
	int err = 0;

	nt = kzalloc(sizeof(*nt), GFP_KERNEL);
	s = kstrndup(buf, count, GFP_KERNEL);
	if (!nt || !s) {
		err = -ENOMEM;
		goto out;
	}
	rtnl_lock();
	p = s;
	while (!err && (tok = strsep(&p, " \t\n"))) {
		struct brtag_ent *e;

		if (!*tok)
			continue;
		if (nt->s.n == BRTAG_MAX) {
			err = -E2BIG;
			break;
		}
		at = strchr(tok, '@');
		if (at)
			*at++ = 0;
		if (parse_mac(tok, mac) || is_multicast_ether_addr(mac) || is_zero_ether_addr(mac)) {
			err = -EINVAL;
			break;
		}
		e = &nt->s.e[nt->s.n++];
		e->mac = ether_addr_to_u64(mac);
		if (at) {
			struct net_device *dev = __dev_get_by_name(&init_net, at);

			if (!dev) {
				err = -ENODEV;
				break;
			}
			e->ifindex = dev->ifindex;
		}
	}
	if (!err && nt->s.n)
		err = l3_hooks_set(true);	/* before the set is used: a tag is never without its hooks */
	if (!err) {
		brtag_sort(&nt->s);
		old = rcu_dereference_protected(l3_tags, lockdep_rtnl_is_held());
		rcu_assign_pointer(l3_tags, nt->s.n ? nt : NULL);
		if (!nt->s.n)
			kfree(nt);
		nt = NULL;
		if (old)
			kfree_rcu(old, rcu);
		l3_hooks_sync();
	}
	rtnl_unlock();
out:
	kfree(nt);
	kfree(s);
	return err ? err : count;
}

static ssize_t tags_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	const struct brtag_set *t;
	unsigned int i;
	int len = 0;

	rcu_read_lock();
	t = l3_tags_rcu();
	for (i = 0; t && i < t->n; i++) {
		const struct net_device *dev = t->e[i].ifindex ? dev_get_by_index_rcu(&init_net, t->e[i].ifindex) : NULL;
		u8 mac[ETH_ALEN];

		u64_to_ether_addr(t->e[i].mac, mac);
		len += scnprintf(buf + len, PAGE_SIZE - len, dev ? "%pM@%s\n" : "%pM\n", mac, dev ? dev->name : "");
	}
	rcu_read_unlock();
	return len;
}

/* format one line (shared by sysfs and procfs; L3DEV_LINE fits 16 FMRs) */
#define L3DEV_LINE	1024

/* rtnl held */
static const char *leg_name(const struct l3dev_ctx *c)
{
	struct net_device *d = c->leg ? __dev_get_by_index(&init_net, c->leg) : NULL;

	return d ? d->name : "-";
}

static int fmt_ctx(char *b, struct l3dev_ctx *c)
{
	int len, i;

	len = scnprintf(b, L3DEV_LINE,
		"%s ifindex=%d under=%s real=%s lif=%d vlan=%u wire=%x bond=%u bridge=%u leg=%s peer=%pM tag=%pM fam=%u marked=%u nhop4=%d nhop6=%d mtu=%u esp_hw=%u psid=%u/%u/%u esp_refused=%lu esp_reason=%s esp_steered=%lu fmr=%d rx=%lu tx=%lu fmr_hits=%lu",
		c->dev->name, c->dev->ifindex, c->under->name, c->real->name, c->lif, c->vlan, c->wire, c->bond, c->bridge, leg_name(c),
		c->peer, c->tag, c->fam,
		c->marked, c->nh[0].ok ? c->nh[0].idx : -1, c->nh[1].ok ? c->nh[1].idx : -1, c->dev->mtu,
		c->dev->xfrmdev_ops == &l3dev_xfrm_ops && !!(c->dev->features & NETIF_F_HW_ESP), c->psid.off, c->psid.len, c->psid.psid,
		c->esp_refused, c->esp_reason, c->esp_steered, c->nfmr, c->rx, c->tx, c->fmr_hits);
	for (i = 0; i < c->nfmr; i++)
		len += scnprintf(b + len, L3DEV_LINE - len, " %pI4/%pI4", &c->fmr[i].net, &c->fmr[i].mask);
	len += scnprintf(b + len, L3DEV_LINE - len, "\n");
	return len;
}

static bool dev_listed(struct net_device *dev)
{
	return xgs_fp_capable(dev) || dev->type == ARPHRD_PPP || dev->type == ARPHRD_TUNNEL6 ||
	       is_vlan_dev(dev) || (dev->priv_flags & IFF_EBRIDGE);
}

static int fmt_dev(char *b, struct net_device *dev)
{
	int len;

	len = scnprintf(b, L3DEV_LINE, "%s ifindex=%d type=%u up=%u fp_capable=%u offload_disable=%u lif=%d",
			dev->name, dev->ifindex, dev->type, !!(dev->flags & IFF_UP), xgs_fp_capable(dev),
			xgs_fp_offload_disable(dev), xgs_fp_lifindex(dev));
	if (is_vlan_dev(dev))
		len += scnprintf(b + len, L3DEV_LINE - len, " vlan=%u proto=%04x parent=%s parent_is_vlan=%u real=%s",
				 vlan_dev_vlan_id(dev), ntohs(vlan_dev_vlan_proto(dev)), vlan_dev_priv(dev)->real_dev->name,
				 is_vlan_dev(vlan_dev_priv(dev)->real_dev), vlan_dev_real_dev(dev)->name);
	if (dev->type == ARPHRD_ETHER)
		len += scnprintf(b + len, L3DEV_LINE - len, " mac=%pM rx_handler_busy=%u",
				 xgs_dev_addr(dev), netdev_is_rx_handler_busy(dev));
	if (ctx_lookup(dev->ifindex))
		len += scnprintf(b + len, L3DEV_LINE - len, " l3dev_bound=1");
	len += scnprintf(b + len, L3DEV_LINE - len, "\n");
	return len;
}

/* sysfs: one page; ends with "# truncated <total>" when full (the control plane then reads procfs) */
static ssize_t status_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct l3dev_ctx *c;
	ssize_t len = 0;
	char *line;
	int n;

	line = kmalloc(L3DEV_LINE, GFP_KERNEL);
	if (!line)
		return -ENOMEM;
	rtnl_lock();
	list_for_each_entry(c, &ctx_list, list) {
		n = fmt_ctx(line, c);
		if (len + n > PAGE_SIZE - 32) {
			len += scnprintf(buf + len, PAGE_SIZE - len, "# truncated %u\n", nctx);
			break;
		}
		memcpy(buf + len, line, n);
		len += n;
	}
	rtnl_unlock();
	kfree(line);
	return len;
}

static ssize_t count_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	unsigned int n;

	rtnl_lock();
	n = nctx;
	rtnl_unlock();
	return sysfs_emit(buf, "%u\n", n);
}

static ssize_t devs_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct net_device *dev;
	ssize_t len = 0;
	char *line;
	int n;

	line = kmalloc(L3DEV_LINE, GFP_KERNEL);
	if (!line)
		return -ENOMEM;
	rtnl_lock();
	for_each_netdev(&init_net, dev) {
		if (!dev_listed(dev))
			continue;
		n = fmt_dev(line, dev);
		if (len + n > PAGE_SIZE - 32) {
			len += scnprintf(buf + len, PAGE_SIZE - len, "# truncated\n");
			break;
		}
		memcpy(buf + len, line, n);
		len += n;
	}
	rtnl_unlock();
	kfree(line);
	return len;
}

/* procfs: single_open builds the whole snapshot in one show, later read() calls only copy from it */
static struct proc_dir_entry *l3dev_proc;

static int proc_status_show(struct seq_file *m, void *v)
{
	struct l3dev_ctx *c;
	char *line;

	line = kmalloc(L3DEV_LINE, GFP_KERNEL);
	if (!line)
		return -ENOMEM;
	rtnl_lock();
	list_for_each_entry(c, &ctx_list, list) {
		fmt_ctx(line, c);
		seq_puts(m, line);
	}
	rtnl_unlock();
	kfree(line);
	npu_brnh_retag_show(m);
	return 0;
}

static int proc_devs_show(struct seq_file *m, void *v)
{
	struct net_device *dev;
	char *line;

	line = kmalloc(L3DEV_LINE, GFP_KERNEL);
	if (!line)
		return -ENOMEM;
	rtnl_lock();
	for_each_netdev(&init_net, dev) {
		if (!dev_listed(dev))
			continue;
		fmt_dev(line, dev);
		seq_puts(m, line);
	}
	rtnl_unlock();
	kfree(line);
	return 0;
}

static struct kobj_attribute bind_attr = __ATTR_WO(bind);
static struct kobj_attribute unbind_attr = __ATTR_WO(unbind);
static struct kobj_attribute status_attr = __ATTR_RO(status);
static struct kobj_attribute devs_attr = __ATTR_RO(devs);
static struct kobj_attribute count_attr = __ATTR_RO(count);
static struct kobj_attribute tags_attr = __ATTR_RW(tags);
static struct attribute *l3dev_attrs[] = {
	&bind_attr.attr, &unbind_attr.attr, &status_attr.attr, &devs_attr.attr, &count_attr.attr, &espmap_attr.attr, &bridge_esp_attr.attr,
	&tags_attr.attr, NULL,
};
static const struct attribute_group l3dev_attr_group = { .attrs = l3dev_attrs };

static int xgs_abi_selfcheck(void)
{
	struct net_device *dev;
	int checked = 0, capable = 0, ports = 0;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		const u8 *a = xgs_dev_addr(dev);

		if (dev->type != ARPHRD_ETHER)
			continue;
		if (!a || !virt_addr_valid(a) || dev->addr_len != ETH_ALEN) {
			rcu_read_unlock();
			npu_verr("l3dev: dev_addr pointer self-check failed on %s (dev_addr=%px)\n", dev->name, a);
			return -EINVAL;
		}
		if (!strncmp(dev->name, "Port", 4) && !strchr(dev->name, '.')) { /* board: only the "Port" prefix is used for the ABI self-check; the vendor names every model's ports Port<NPU label> */
			if (!is_valid_ether_addr(a)) {
				rcu_read_unlock();
				npu_verr("l3dev: invalid current dev_addr on %s (%pM, permanent %pM)\n",
				       dev->name, a, dev->perm_addr);
				return -EINVAL;
			}
			ports++;
		}
		checked++;
		if (xgs_fp_capable(dev)) {
			capable++;
			if (xgs_fp_lifindex(dev) < 0 || xgs_fp_lifindex(dev) > XGS_LIF_NONE) {
				rcu_read_unlock();
				npu_verr("l3dev: fp_lifindex self-check failed on %s (%d)\n", dev->name, xgs_fp_lifindex(dev));
				return -EINVAL;
			}
		}
	}
	rcu_read_unlock();
	if (!ports) {
		npu_verr("l3dev: ABI self-check found no PortN device to verify dev_addr offset\n");
		return -EINVAL;
	}
	npu_vinfo("l3dev: ABI self-check ok (%d ethernet devs, %d PortN verified, %d fp_capable)\n", checked, ports, capable);
	return 0;
}

static int __net_init l3dev_net_init(struct net *net)
{
	if (net != &init_net)
		return 0;
	return nf_register_net_hooks(net, l3dev_hook_ops, ARRAY_SIZE(l3dev_hook_ops));
}

static void __net_exit l3dev_net_exit(struct net *net)
{
	if (net != &init_net)
		return;
	nf_unregister_net_hooks(net, l3dev_hook_ops, ARRAY_SIZE(l3dev_hook_ops));
}

static struct pernet_operations l3dev_net_ops = {
	.init = l3dev_net_init,
	.exit = l3dev_net_exit,
};

static int __init xgs_l3dev_init(void)
{
	int ret;

	/* offsets verified against the vendor 6.6.116 binaries */
	BUILD_BUG_ON(offsetof(struct nf_conn, ustentry) != 0xb0);
	BUILD_BUG_ON(offsetof(struct ust_entry, data.flags.flags) != 0x78);
	BUILD_BUG_ON(offsetof(struct neighbour, fp_nhop) != 0x84);
	BUILD_BUG_ON(offsetof(struct neighbour, nud_state) != 0x88 || offsetof(struct neighbour, ha) != 0x98 ||
		     offsetof(struct neighbour, ops) != 0x130 || offsetof(struct neighbour, dev) != 0x168);
	BUILD_BUG_ON(offsetof(struct net_device, priv_flags) != 0xc8);
	BUILD_BUG_ON(offsetof(struct net_device, ifindex) != 0xe0);
	BUILD_BUG_ON(offsetof(struct net_device, mtu) != 0xe8);
	BUILD_BUG_ON(offsetof(struct net_device, perm_addr) != 0x234);
	BUILD_BUG_ON(sizeof(struct net_device) != XGS_NDEV_SIZE);
	BUILD_BUG_ON(offsetof(struct sk_buff, dev) != 0x10 || offsetof(struct sk_buff, _skb_refdst) != 0x58 ||
		     offsetof(struct sk_buff, _nfct) != 0x68 || offsetof(struct sk_buff, len) != 0x70 ||
		     offsetof(struct sk_buff, mark) != 0xa0 || offsetof(struct sk_buff, network_header) != 0xb0 ||
		     offsetof(struct sk_buff, head) != 0xe8 || sizeof(struct sk_buff) != 0x108);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, vlan_id) != 0xaa);
	/* vlan_dev_priv.real_dev in the vendor 8021q.ko */
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, real_dev) != 0xb0);
	BUILD_BUG_ON(UST_FLAG_DONT_OFFLOAD != 81 || UST_FLAG_FORWARD_CT != 54);
	BUILD_BUG_ON(NHOP_UNASSIGNED != 65535);

	ret = xgs_abi_selfcheck();
	if (ret)
		return ret;
	INIT_DELAYED_WORK(&leg_work, l3dev_leg_work);
	l3dev_kobj = kobject_create_and_add("l3dev", npu_sysfs_kobj);
	if (!l3dev_kobj)
		return -ENOMEM;
	ret = sysfs_create_group(l3dev_kobj, &l3dev_attr_group);
	if (ret)
		goto err_kobj;
	ret = -ENOMEM;
	l3dev_proc = proc_mkdir("l3dev", npu_proc_dir);
	if (!l3dev_proc ||
	    !proc_create_single("status", 0444, l3dev_proc, proc_status_show) ||
	    !proc_create_single("devs", 0444, l3dev_proc, proc_devs_show))
		goto err_proc;
	ret = register_pernet_subsys(&l3dev_net_ops);
	if (ret)
		goto err_proc;
	ret = register_netdevice_notifier(&l3dev_netdev_nb);
	if (ret)
		goto err_pernet;
	l3_xfrm_init();
	return 0;
err_pernet:
	unregister_pernet_subsys(&l3dev_net_ops);
err_proc:
	if (l3dev_proc)
		proc_remove(l3dev_proc);
	sysfs_remove_group(l3dev_kobj, &l3dev_attr_group);
err_kobj:
	kobject_put(l3dev_kobj);
	return ret;
}

static void __exit xgs_l3dev_exit(void)
{
	/* unbind and restore the QinQ guard fields first, then unregister the notifier (it replays
	 * UNREGISTER and empties the qq table) */
	spin_lock_bh(&l3_refresh_lock);	/* no gate refresh is queued after this */
	l3_refresh_on = false;
	spin_unlock_bh(&l3_refresh_lock);
	cancel_work_sync(&l3_refresh_work);
	rtnl_lock();
	unbind_all("module unload");
	{
		struct l3_tags *t = rcu_dereference_protected(l3_tags, lockdep_rtnl_is_held());

		RCU_INIT_POINTER(l3_tags, NULL);
		l3_hooks_set(false);
		if (t)
			kfree_rcu(t, rcu);
	}
	rtnl_unlock();
	l3_xfrm_exit();
	unregister_netdevice_notifier(&l3dev_netdev_nb);
	unregister_pernet_subsys(&l3dev_net_ops);
	natleak_exit();
	proc_remove(l3dev_proc);
	sysfs_remove_group(l3dev_kobj, &l3dev_attr_group);
	cancel_delayed_work_sync(&leg_work);	/* after the last bind could have started it */
	kobject_put(l3dev_kobj);
	rcu_barrier();
}

module_init(xgs_l3dev_init);
module_exit(xgs_l3dev_exit);

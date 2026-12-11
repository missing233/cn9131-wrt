// SPDX-License-Identifier: GPL-2.0
/* devstats: add NPU-forwarded traffic to the counters of bridge, PPP and tunnel devices, which have
 * no NPU LIF. The FORWARD hook records each direction's L3 devices; NPU connection deltas are added
 * to them as the software path would count. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kprobes.h>
#include <linux/netdevice.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/hashtable.h>
#include <linux/notifier.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <uapi/net/sfos/fastpath/fastpath_defs.h>
#include "../npu/npu_core.h"
#include "../xgs_ndev.h"
#include "devstats_rec.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("Count NPU-forwarded traffic on bridges, PPP and tunnel devices (XGS136 NPU offload)");

static unsigned int tracked;
module_param(tracked, uint, 0444);
MODULE_PARM_DESC(tracked, "connections with recorded devices");
static unsigned long reports;
module_param(reports, ulong, 0444);
MODULE_PARM_DESC(reports, "NPU statistics updates added to devices");
static unsigned long unknown;
module_param(unknown, ulong, 0444);
MODULE_PARM_DESC(unknown, "NPU statistics updates for connections without recorded devices");

/* from the patched ppp_generic; NULL with the vendor module: PPP is not counted */
static int (*ppp_add)(struct net_device *dev, bool tx, u64 packets, u64 bytes);

struct ds_ent {
	struct hlist_node node;
	struct rcu_head rcu;
	const struct nf_conn *ct;
	struct ds_rec rec;
};

#define DS_BITS 14
static DEFINE_HASHTABLE(ds_tab, DS_BITS);
static DEFINE_SPINLOCK(ds_lock);
static unsigned int ds_net_id;

/* devices of the packet that creates a connection, until conntrack confirms it on this CPU */
struct ds_first {
	const struct nf_conn *ct;
	unsigned int dir;
	int in, out;
};
static DEFINE_PER_CPU(struct ds_first, ds_first);

static struct ds_ent *ds_find(const struct nf_conn *ct)
{
	struct ds_ent *e;

	hash_for_each_possible_rcu(ds_tab, e, node, (unsigned long)ct)
		if (e->ct == ct)
			return e;
	return NULL;
}

static bool ds_hw(const struct net_device *dev)
{
	return ds_hw_counted(netif_is_bond_master(dev), xgs_fp_capable(dev), xgs_fp_lifindex(dev));
}

static void ds_add(u64_stats_t *p, u64_stats_t *b, struct u64_stats_sync *sync, u64 pkts, u64 bytes)
{
	u64_stats_update_begin(sync);
	u64_stats_add(p, pkts);
	u64_stats_add(b, bytes);
	u64_stats_update_end(sync);
}

/* the device and, below a VLAN device, its real device down to a hardware-counted one */
static void ds_credit(struct net_device *dev, int tx, u64 pkts, u64 l3bytes)
{
	for (; dev && !ds_hw(dev); dev = is_vlan_dev(dev) ? vlan_dev_priv(dev)->real_dev : NULL) {
		u64 bytes = ds_bytes(tx, dev->type == ARPHRD_ETHER, pkts, l3bytes);

		if (dev->netdev_ops->ndo_get_stats64 == dev_get_tstats64) {
			struct pcpu_sw_netstats *s = this_cpu_ptr(dev->tstats);

			if (tx)
				ds_add(&s->tx_packets, &s->tx_bytes, &s->syncp, pkts, bytes);
			else
				ds_add(&s->rx_packets, &s->rx_bytes, &s->syncp, pkts, bytes);
		} else if (is_vlan_dev(dev)) {
			struct vlan_pcpu_stats *s = this_cpu_ptr(vlan_dev_priv(dev)->vlan_pcpu_stats);

			if (tx)
				ds_add(&s->tx_packets, &s->tx_bytes, &s->syncp, pkts, bytes);
			else
				ds_add(&s->rx_packets, &s->rx_bytes, &s->syncp, pkts, bytes);
		} else if (dev->type == ARPHRD_PPP && ppp_add) {
			ppp_add(dev, tx, pkts, bytes);
		}
	}
}

/* sp2fp nf_ct_offload_acct_updates(ct, stats[2], ...): every NPU delta goes through it, the periodic update
 * (fp2sp_ct_refresh_acct_pkts) and the last one of a reclaim the CPU starts (sp_reclaim_connection) */
static int ds_report(struct kprobe *kp, struct pt_regs *regs)
{
	struct nf_conn *ct = (void *)regs->di;
	const struct nf_ct_offload_stats *st = (void *)regs->si;
	struct ds_rec rec;
	struct ds_ent *e;
	unsigned int dir;
	int in, out;

	if (!(st[0].packets | st[1].packets))
		return 0;
	rcu_read_lock();
	e = ds_find(ct);
	if (!e) {
		unknown++;
		goto out;
	}
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		rec.in[dir] = READ_ONCE(e->rec.in[dir]);
		rec.out[dir] = READ_ONCE(e->rec.out[dir]);
	}
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		if (!st[dir].packets || !ds_rec_get(&rec, dir, &in, &out))
			continue;
		ds_credit(dev_get_by_index_rcu(nf_ct_net(ct), in), 0, st[dir].packets, st[dir].bytes);
		ds_credit(dev_get_by_index_rcu(nf_ct_net(ct), out), 1, st[dir].packets, st[dir].bytes);
	}
	reports++;
out:
	rcu_read_unlock();
	return 0;
}
static struct kprobe report_probe = {.symbol_name = "nf_ct_offload_acct_updates", .pre_handler = ds_report};

static void ds_insert(const struct nf_conn *ct, unsigned int dir, int in, int out)
{
	struct ds_ent *e = kzalloc(sizeof(*e), GFP_ATOMIC);

	if (!e)
		return;
	e->ct = ct;
	ds_rec_note(&e->rec, dir, in, out);
	spin_lock_bh(&ds_lock);
	/* the dying bit is set before the destroy event, which takes ds_lock */
	if (nf_ct_is_dying(ct) || ds_find(ct)) {
		spin_unlock_bh(&ds_lock);
		kfree(e);
		return;
	}
	hash_add_rcu(ds_tab, &e->node, (unsigned long)ct);
	tracked++;
	spin_unlock_bh(&ds_lock);
}

static unsigned int ds_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned int dir;
	struct ds_ent *e;
	int in, out;

	if (!ct || !ct->ustentry)
		return NF_ACCEPT;
	dir = CTINFO2DIR(ctinfo);
	in = state->in->ifindex;
	out = state->out->ifindex;
	/* the NPU may take a UDP flow after its first packet: no later packet would pass here. An
	 * unconfirmed connection gets no destroy event; the entry is made when it is confirmed. */
	if (!nf_ct_is_confirmed(ct)) {
		struct ds_first *f = get_cpu_ptr(&ds_first);

		*f = (struct ds_first){ .ct = ct, .dir = dir, .in = in, .out = out };
		put_cpu_ptr(&ds_first);
		return NF_ACCEPT;
	}
	rcu_read_lock();
	e = ds_find(ct);
	if (e && (READ_ONCE(e->rec.in[dir]) != in || READ_ONCE(e->rec.out[dir]) != out)) {
		WRITE_ONCE(e->rec.in[dir], in);
		WRITE_ONCE(e->rec.out[dir], out);
	}
	rcu_read_unlock();
	/* a connection created before devstats started has no event extension: no destroy event */
	if (!e && nf_ct_ecache_exist(ct))
		ds_insert(ct, dir, in, out);
	return NF_ACCEPT;
}

static int ds_ct_event(struct notifier_block *nb, unsigned long events, void *ptr)
{
	const struct nf_ct_event *item = ptr;
	struct ds_first *f, first = {};
	struct ds_ent *e;

	if (events & (1 << IPCT_DESTROY)) {
		spin_lock_bh(&ds_lock);
		e = ds_find(item->ct);
		if (e) {
			hash_del_rcu(&e->node);
			tracked--;
		}
		spin_unlock_bh(&ds_lock);
		if (e)
			kfree_rcu(e, rcu);
		return NOTIFY_DONE;
	}
	/* confirmation delivers NEW/RELATED in the POSTROUTING of the packet the hook saw */
	if (!(events & ((1 << IPCT_NEW) | (1 << IPCT_RELATED))))
		return NOTIFY_DONE;
	f = get_cpu_ptr(&ds_first);
	if (f->ct == item->ct) {
		first = *f;
		f->ct = NULL;
	}
	put_cpu_ptr(&ds_first);
	if (first.ct)
		ds_insert(first.ct, first.dir, first.in, first.out);
	return NOTIFY_DONE;
}

static const struct nf_hook_ops ds_ops[] = {
	{ .hook = ds_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_FORWARD, .priority = NF_IP_PRI_LAST },
	{ .hook = ds_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_FORWARD, .priority = NF_IP6_PRI_LAST },
};

static int __net_init ds_net_init(struct net *net)
{
	struct notifier_block *nb = net_generic(net, ds_net_id);
	int err;

	nb->notifier_call = ds_ct_event;
	err = nf_conntrack_register_chain_notifier(net, nb);
	if (err)
		return err;
	err = nf_register_net_hooks(net, ds_ops, ARRAY_SIZE(ds_ops));
	if (err)
		nf_conntrack_unregister_chain_notifier(net, nb);
	return err;
}

/* conntrack leaves the namespace after this: its connections are still alive here, but their
 * destroy events would no longer reach us */
static void __net_exit ds_net_exit(struct net *net)
{
	struct hlist_node *tmp;
	struct ds_ent *e;
	unsigned int i;

	nf_unregister_net_hooks(net, ds_ops, ARRAY_SIZE(ds_ops));
	nf_conntrack_unregister_chain_notifier(net, net_generic(net, ds_net_id));
	spin_lock_bh(&ds_lock);
	hash_for_each_safe(ds_tab, i, tmp, e, node)
		if (net_eq(nf_ct_net(e->ct), net)) {
			hash_del_rcu(&e->node);
			tracked--;
			kfree_rcu(e, rcu);
		}
	spin_unlock_bh(&ds_lock);
}

static struct pernet_operations ds_net_ops = {
	.init = ds_net_init,
	.exit = ds_net_exit,
	.id = &ds_net_id,
	.size = sizeof(struct notifier_block),
};

static int __init xgs_devstats_init(void)
{
	int err;

	ppp_add = __symbol_get("ppp_offload_stats_add");
	err = register_pernet_subsys(&ds_net_ops);
	if (err)
		goto put;
	err = register_kprobe(&report_probe);
	if (!err)
		return 0;
	unregister_pernet_subsys(&ds_net_ops);
put:
	if (ppp_add)
		__symbol_put("ppp_offload_stats_add");
	return err;
}

static void __exit xgs_devstats_exit(void)
{
	unregister_kprobe(&report_probe);
	unregister_pernet_subsys(&ds_net_ops);
	if (ppp_add)
		__symbol_put("ppp_offload_stats_add");
}

module_init(xgs_devstats_init);
module_exit(xgs_devstats_exit);

// SPDX-License-Identifier: GPL-2.0
/* fwdct: set UST FORWARD_CT in NF_INET_FORWARD (SFOS sets it from user space; sp2fp refuses offload
 * without it) and re-offload connections after retransmission bursts (xgs_fwdct_reoffload.h). */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/jiffies.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/hash.h>
#include <linux/list.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/sfos/fastpath/sp_defs.h>
#include "xgs_fwdct_reoffload.h"
MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("Set UST FORWARD_CT on forwarded conntrack entries; clear DONT_OFFLOAD after retransmission bursts (XGS136 NPU offload)");
MODULE_VERSION("2026.10.31-reoffload");

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = set FORWARD_CT in FORWARD hook (default), 0 = pass through");
static unsigned long marked;
module_param(marked, ulong, 0444);
MODULE_PARM_DESC(marked, "connections newly marked FORWARD_CT");
static unsigned long seen;
module_param(seen, ulong, 0444);
MODULE_PARM_DESC(seen, "forwarded packets with conntrack seen by the hook");
static unsigned long noust;
module_param(noust, ulong, 0444);
MODULE_PARM_DESC(noust, "forwarded packets whose conntrack has no UST entry");

static bool reoffload = true;
module_param(reoffload, bool, 0644);
MODULE_PARM_DESC(reoffload, "1 = clear DONT_OFFLOAD after in-order segments (default), 0 = leave it");
static unsigned int reoffload_segments = 16;
module_param(reoffload_segments, uint, 0644);
MODULE_PARM_DESC(reoffload_segments, "in-order forwarded TCP segments before the first clear (default 16)");
static unsigned int reoffload_max = 1024;
module_param(reoffload_max, uint, 0644);
MODULE_PARM_DESC(reoffload_max, "upper bound of the doubled requirement (default 1024)");
static unsigned long reoffloaded;
module_param(reoffloaded, ulong, 0444);
MODULE_PARM_DESC(reoffloaded, "DONT_OFFLOAD flags cleared");
static unsigned int tracked;
module_param(tracked, uint, 0444);
MODULE_PARM_DESC(tracked, "connections currently counted down");

#define RO_BITS 8
#define RO_IDLE (120 * HZ)
#define RO_GC (30 * HZ)
struct ro_entry {
	struct hlist_node node;
	const struct nf_conn *ct;
	u32 id;
	unsigned long last;
	struct reoffload_state st;
};
static struct hlist_head ro_tab[1 << RO_BITS];
static DEFINE_SPINLOCK(ro_lock);
static bool ro_running;
static struct delayed_work ro_gc_work;

static struct ro_entry *ro_find(const struct nf_conn *ct, u32 id, bool create)
{
	struct hlist_head *h = &ro_tab[hash_ptr((void *)ct, RO_BITS)];
	struct ro_entry *e;

	hlist_for_each_entry(e, h, node) {
		if (e->ct != ct)
			continue;
		if (e->id == id)
			return e;
		/* the pointer was reused by a new connection */
		hlist_del(&e->node);
		kfree(e);
		tracked--;
		break;
	}
	if (!create)
		return NULL;
	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (!e)
		return NULL;
	e->ct = ct;
	e->id = id;
	hlist_add_head(&e->node, h);
	tracked++;
	return e;
}

static void ro_gc(struct work_struct *w)
{
	struct hlist_node *tmp;
	struct ro_entry *e;
	unsigned int i;

	spin_lock_bh(&ro_lock);
	for (i = 0; i < ARRAY_SIZE(ro_tab); i++)
		hlist_for_each_entry_safe(e, tmp, &ro_tab[i], node)
			if (time_after(jiffies, e->last + RO_IDLE)) {
				hlist_del(&e->node);
				kfree(e);
				tracked--;
			}
	spin_unlock_bh(&ro_lock);
	schedule_delayed_work(&ro_gc_work, RO_GC);
}

static void ro_flush(void)
{
	struct hlist_node *tmp;
	struct ro_entry *e;
	unsigned int i;

	spin_lock_bh(&ro_lock);
	for (i = 0; i < ARRAY_SIZE(ro_tab); i++)
		hlist_for_each_entry_safe(e, tmp, &ro_tab[i], node) {
			hlist_del(&e->node);
			kfree(e);
		}
	tracked = 0;
	spin_unlock_bh(&ro_lock);
}

/* a forwarded TCP segment: count it down, clear DONT_OFFLOAD when due. The FORWARD hook also runs in process
 * context (nf_reinject of an NFQUEUE verdict), so the lock keeps softirqs off against the receive path. */
static void ro_segment(struct nf_conn *ct)
{
	int flag_set = !!UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
	unsigned int retrans = READ_ONCE(ct->proto.tcp.retrans);
	struct ro_entry *e;
	int clear;

	spin_lock_bh(&ro_lock);
	e = ro_find(ct, nf_ct_get_id(ct), flag_set);
	if (!e) {
		spin_unlock_bh(&ro_lock);
		return;
	}
	e->last = jiffies;
	clear = reoffload_step(&e->st, flag_set, retrans, READ_ONCE(reoffload_segments), READ_ONCE(reoffload_max));
	spin_unlock_bh(&ro_lock);
	/* perpkt/ttlkeep keep it on the host for a rule the NPU cannot follow; clearing would offload it at once */
	if (clear && (npu_perpkt_pinned(ct) > 0 || npu_ttlkeep_pinned(ct) > 0))
		clear = 0;
	if (clear) {
		UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
		reoffloaded++;
	}
}

/* Store the NPU microflow ids of a forwarded TCP packet in its connection (ct->lock).
 * Other protocols: sp_connection_offload. */
static void fwdct_tcp_mflow(struct sk_buff *skb, struct nf_conn *ct, int dir)
{
	struct sp_func_kernel *spapi = READ_ONCE(spk_api);

	if (!spapi || !spapi->sp_copy_mflow_skb_to_ct_p)
		return;
	spin_lock_bh(&ct->lock);	/* sp_connection_offload reads the ids under it */
	spapi->sp_copy_mflow_skb_to_ct_p(skb, ct, dir);
	spin_unlock_bh(&ct->lock);
}

/* Bridged connections never pass the IP FORWARD hook; l2fwd reports their segments. */
void npu_fwdct_bridged(struct sk_buff *skb, struct nf_conn *ct, int dir)
{
	if (nf_ct_protonum(ct) != IPPROTO_TCP)
		return;
	fwdct_tcp_mflow(skb, ct, dir);
	if (READ_ONCE(ro_running) && READ_ONCE(reoffload))
		ro_segment(ct);
}

static unsigned int xgs_fwdct_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;

	if (!READ_ONCE(enable))
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &ctinfo);
	if (!ct)		/* no ct, or untracked */
		return NF_ACCEPT;
	seen++;
	if (!ct->ustentry) {
		noust++;
		return NF_ACCEPT;
	}
	/* set once; the first set goes through the vendor macro (UST notifier) */
	if (!UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_FORWARD_CT)) {
		UST_SET_FLAG_ATOMIC(ct, UST_FLAG_FORWARD_CT);
		marked++;
	}
	if (nf_ct_protonum(ct) == IPPROTO_TCP) {
		fwdct_tcp_mflow(skb, ct, CTINFO2DIR(ctinfo));
		if (READ_ONCE(reoffload))
			ro_segment(ct);
	}
	return NF_ACCEPT;
}

static const struct nf_hook_ops xgs_fwdct_ops[] = {
	{
		.hook		= xgs_fwdct_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_FORWARD,
		.priority	= NF_IP_PRI_FILTER + 1,
	},
	{
		.hook		= xgs_fwdct_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_FORWARD,
		.priority	= NF_IP6_PRI_FILTER + 1,
	},
};

static int __net_init xgs_fwdct_net_init(struct net *net)
{
	return nf_register_net_hooks(net, xgs_fwdct_ops, ARRAY_SIZE(xgs_fwdct_ops));
}

static void __net_exit xgs_fwdct_net_exit(struct net *net)
{
	nf_unregister_net_hooks(net, xgs_fwdct_ops, ARRAY_SIZE(xgs_fwdct_ops));
}

static struct pernet_operations xgs_fwdct_net_ops = {
	.init = xgs_fwdct_net_init,
	.exit = xgs_fwdct_net_exit,
};

static int __init xgs_fwdct_init(void)
{
	int err;

	BUILD_BUG_ON(offsetof(struct nf_conn, ustentry) != 0xb0);
	BUILD_BUG_ON(offsetof(struct ust_entry, data.flags.flags) != 0x78);
	BUILD_BUG_ON(UST_FLAG_FORWARD_CT != 54);
	BUILD_BUG_ON(UST_FLAG_DONT_OFFLOAD != 81);
	INIT_DELAYED_WORK(&ro_gc_work, ro_gc);
	err = register_pernet_subsys(&xgs_fwdct_net_ops);
	if (err)
		return err;
	schedule_delayed_work(&ro_gc_work, RO_GC);
	WRITE_ONCE(ro_running, true);
	return 0;
}

static void __exit xgs_fwdct_exit(void)
{
	unregister_pernet_subsys(&xgs_fwdct_net_ops);
	WRITE_ONCE(ro_running, false);
	cancel_delayed_work_sync(&ro_gc_work);
	synchronize_net();
	ro_flush();
}

module_init(xgs_fwdct_init);
module_exit(xgs_fwdct_exit);

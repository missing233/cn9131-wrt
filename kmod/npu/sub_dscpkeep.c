// SPDX-License-Identifier: GPL-2.0
#define NPU_SUB dscpkeep
#include "npu_sub.h"
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <net/dsfield.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include "npu_nft.h"
#include "nft_rwsite.h"

#define DSCP_ALLOC(size) kzalloc(size, GFP_ATOMIC)
#define DSCP_FREE(ptr) kfree(ptr)
#include "dscpkeep_table.h"

static struct dscp_table dscp_records = { .limit = 65536 };
static DEFINE_SPINLOCK(dscp_lock);
static bool dscp_running;
static struct kprobe dscp_destroy_probe;

/* ip/ip6 dscp set (fw4 set_dscp), iptables-nft -j DSCP/-j TOS; only rewrites every packet of a
 * connection gets alike (nn_rw_stable): perpkt keeps the others on the host */
static struct rw_probes dscp_rw;
static struct rw_plan __rcu *dscp_plan;
static DEFINE_MUTEX(dscp_plan_lock);

int npu_dscpkeep_lookup(const struct nf_conn *ct, unsigned int dir, u8 *value)
{
	unsigned long flags;
	int found = -1, v;

	if (dir >= IP_CT_DIR_MAX)
		return -1;
	spin_lock_irqsave(&dscp_lock, flags);
	if (dscp_running) {
		v = dscp_lookup(&dscp_records, (unsigned long)ct, dir);
		found = v >= 0;
		*value = found ? v : 0;
	}
	spin_unlock_irqrestore(&dscp_lock, flags);
	return found;
}
EXPORT_SYMBOL_GPL(npu_dscpkeep_lookup);

/* every policy revision, before it is published (npu_sfos_newevent) */
void npu_dscpkeep_invalidate(void)
{
	unsigned long flags;

	spin_lock_irqsave(&dscp_lock, flags);
	dscp_invalidate(&dscp_records);
	spin_unlock_irqrestore(&dscp_lock, flags);
}

/* Every walk (ruleev), before the revision is published; rs NULL: nothing is learned. */
void npu_dscpkeep_rescan(const struct nn_ruleset *rs)
{
	mutex_lock(&dscp_plan_lock);
	if (READ_ONCE(dscp_running))
		rw_publish(&dscp_plan, rw_plan_build(rs, 1U << NN_RW_DSCP | 1U << NN_RW_TOS, true),
			   &dscp_plan_lock);
	mutex_unlock(&dscp_plan_lock);
}

static int dscp_rw_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return rw_entry(&dscp_plan, ri, regs);
}

static int dscp_rw_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rw_call *c = (void *)ri->data;
	struct sk_buff *skb = c->skb;
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned long flags;

	/* locally generated traffic is never offloaded; a pinned connection stays on the host and
	 * its value may change per packet */
	if (!ct || nf_ct_is_template(ct) || !skb->skb_iif || npu_perpkt_pinned(ct) > 0)
		return 0;
	spin_lock_irqsave(&dscp_lock, flags);
	if (dscp_running)
		dscp_hit(&dscp_records, (unsigned long)ct, CTINFO2DIR(ctinfo),
			 rw_done(c) ? XT_CONTINUE : NF_DROP, (unsigned long)skb);
	spin_unlock_irqrestore(&dscp_lock, flags);
	return 0;
}

static unsigned int dscp_enter_hook(void *priv, struct sk_buff *skb,
				    const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned long flags;

	if (!ct || nf_ct_is_template(ct))
		return NF_ACCEPT;
	spin_lock_irqsave(&dscp_lock, flags);
	dscp_enter(&dscp_records, (unsigned long)ct, CTINFO2DIR(ctinfo), (unsigned long)skb);
	spin_unlock_irqrestore(&dscp_lock, flags);
	return NF_ACCEPT;
}

/* A packet may pass several targets; the value it leaves with is the rewrite. */
static unsigned int dscp_leave_hook(void *priv, struct sk_buff *skb,
				    const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned long flags;
	u8 dsfield;
	int changed = 0;

	if (!ct || nf_ct_is_template(ct))
		return NF_ACCEPT;
	dsfield = state->pf == NFPROTO_IPV4 ? ipv4_get_dsfield(ip_hdr(skb)) :
		ipv6_get_dsfield(ipv6_hdr(skb));
	spin_lock_irqsave(&dscp_lock, flags);
	if (dscp_running)
		changed = dscp_leave(&dscp_records, (unsigned long)ct, CTINFO2DIR(ctinfo),
				     (unsigned long)skb, dsfield);
	spin_unlock_irqrestore(&dscp_lock, flags);
	if (changed == DSCP_CHANGED)
		npu_ruleev_refresh();
	return NF_ACCEPT;
}

/* enter: first hook with a conntrack entry, before mangle (-150);
 * leave: after mangle and sfos_hooks; the vendor offload runs after the last POSTROUTING hook */
static const struct nf_hook_ops dscp_hooks[] = {
	{ .hook = dscp_enter_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_PRE_ROUTING,
	  .priority = NF_IP_PRI_CONNTRACK + 1 },
	{ .hook = dscp_enter_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_PRE_ROUTING,
	  .priority = NF_IP6_PRI_CONNTRACK + 1 },
	{ .hook = dscp_leave_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING,
	  .priority = NF_IP_PRI_LAST },
	{ .hook = dscp_leave_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING,
	  .priority = NF_IP6_PRI_LAST },
};

static int dscp_destroy_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long flags;

	/* nf_conntrack_free(struct nf_conn *ct), including unconfirmed entries. */
	spin_lock_irqsave(&dscp_lock, flags);
	dscp_destroy(&dscp_records, regs->di);
	spin_unlock_irqrestore(&dscp_lock, flags);
	return 0;
}

/* npu_ruleev_refresh and the policy revision live in sp2fp/sfos_hooks */
static int dscpkeep_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

static int dscpkeep_init(void)
{
	unsigned long flags;
	int err;

	memset(&dscp_destroy_probe, 0, sizeof(dscp_destroy_probe));
	dscp_destroy_probe.symbol_name = "nf_conntrack_free";
	dscp_destroy_probe.pre_handler = dscp_destroy_pre;
	err = register_kprobe(&dscp_destroy_probe);
	if (err)
		return err;
	err = rw_start(&dscp_rw, dscp_rw_entry, dscp_rw_ret);
	if (err)
		goto out_destroy;
	err = nf_register_net_hooks(&init_net, dscp_hooks, ARRAY_SIZE(dscp_hooks));
	if (err)
		goto out_rw;
	spin_lock_irqsave(&dscp_lock, flags);
	dscp_running = true;
	spin_unlock_irqrestore(&dscp_lock, flags);
	/* the NPU now applies these rewrites: perpkt stops pinning for them at the next walk, which
	 * also builds the plan (a walk runs while advances are off too) */
	npu_perpkt_offloadable(nn_rw_names[NN_RW_DSCP], true);
	npu_perpkt_offloadable(nn_rw_names[NN_RW_TOS], true);
	npu_ruleev_kick();
	return 0;
out_rw:
	rw_stop(&dscp_rw);
out_destroy:
	unregister_kprobe(&dscp_destroy_probe);
	return err;
}

static void dscpkeep_exit(void)
{
	unsigned long flags;

	npu_perpkt_offloadable(nn_rw_names[NN_RW_DSCP], false);
	npu_perpkt_offloadable(nn_rw_names[NN_RW_TOS], false);
	spin_lock_irqsave(&dscp_lock, flags);
	dscp_running = false;
	spin_unlock_irqrestore(&dscp_lock, flags);
	nf_unregister_net_hooks(&init_net, dscp_hooks, ARRAY_SIZE(dscp_hooks));
	rw_stop(&dscp_rw);
	mutex_lock(&dscp_plan_lock);
	rw_publish(&dscp_plan, NULL, &dscp_plan_lock);
	mutex_unlock(&dscp_plan_lock);
	unregister_kprobe(&dscp_destroy_probe);
	spin_lock_irqsave(&dscp_lock, flags);
	dscp_flush(&dscp_records);
	spin_unlock_irqrestore(&dscp_lock, flags);
}

static int dscpkeep_status(char *buf, size_t len)
{
	unsigned long flags;
	int n;

	spin_lock_irqsave(&dscp_lock, flags);
	n = scnprintf(buf, len, "tracked=%u limit=%u full=%lu missed=%lu refreshes=%lu",
		      dscp_records.count, dscp_records.limit, dscp_records.full, rw_missed(&dscp_rw),
		      dscp_records.refreshes);
	spin_unlock_irqrestore(&dscp_lock, flags);
	return n;
}

module_init(dscpkeep_init);
module_exit(dscpkeep_exit);
MODULE_DESCRIPTION("Preserve forwarded DSCP rewrites in NPU microflows");
NPU_SUBSYS_DEFINE(.precheck = dscpkeep_precheck, .status = dscpkeep_status);

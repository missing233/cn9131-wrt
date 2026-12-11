/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Rewrites ttlkeep and dscpkeep learn, seen where nf_tables applies them: kretprobes on
 * nft_payload_set_eval and nft_compat's nft_target_eval_xt, filtered by the expression's address
 * in the live rule blob (rule_level.h says which expressions). The plan is rebuilt on every walk.
 */
#ifndef NPU_NFT_RWSITE_H
#define NPU_NFT_RWSITE_H

#include <linux/kmod.h>
#include <linux/kprobes.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <net/netfilter/nf_tables.h>
#include "npu_nft.h"
#include "rule_level.h"

struct rw_site {
	const void *dp;
	u8 mode, value;
};

struct rw_plan {
	struct rcu_head rcu;
	unsigned int n;
	struct rw_site site[];
};

/* kretprobe data: what the return handler needs */
struct rw_call {
	struct sk_buff *skb;
	const struct nft_regs *regs;
	u8 hook, mode, value;
};

/* both take (const struct nft_expr *, struct nft_regs *, const struct nft_pktinfo *) */
static const char *const rw_evals[] = { "nf_tables:nft_payload_set_eval", "nft_compat:nft_target_eval_xt" };
#define RW_NPROBES ARRAY_SIZE(rw_evals)

struct rw_probes {
	struct kretprobe rp[RW_NPROBES];
	struct kretprobe *rps[RW_NPROBES];
	struct module *mod[RW_NPROBES];
};

static int rw_site_cmp(const void *a, const void *b)
{
	const struct rw_site *x = a, *y = b;

	return x->dp < y->dp ? -1 : x->dp > y->dp;
}

/* the sites of the rule set (nn_rw_site) */
static struct rw_plan *rw_plan_build(const struct nn_ruleset *rs, unsigned int kinds, bool stable)
{
	struct rw_plan *plan = NULL;
	unsigned int i, j, n = 0, pass;
	struct nn_rw w;

	for (pass = 0; pass < 2; pass++) {
		for (i = 0; rs && i < rs->nrule; i++) {
			const struct nn_rule *r = &rs->rules[i];
			const struct nn_expr *x = nn_rule_x(rs, r);

			for (j = 0; j < r->nexpr; j++) {
				if (!nn_rw_site(rs, r, j, kinds, stable, &w))
					continue;
				if (pass)
					plan->site[plan->n++] = (struct rw_site){ x[j].dp, w.mode, w.value };
				else
					n++;
			}
		}
		if (pass)
			break;
		plan = kzalloc(struct_size(plan, site, n), GFP_KERNEL);
		if (!plan)
			return NULL;
	}
	sort(plan->site, plan->n, sizeof(plan->site[0]), rw_site_cmp, NULL);
	return plan;
}

static const struct rw_site *rw_find(const struct rw_plan *plan, const void *dp)
{
	unsigned int lo = 0, hi = plan ? plan->n : 0, mid;

	while (lo < hi) {
		mid = (lo + hi) / 2;
		if (plan->site[mid].dp == dp)
			return &plan->site[mid];
		if (plan->site[mid].dp < dp)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

/* entry handler body: 0 = a planned site, keep the call for the return handler */
static int rw_entry(struct rw_plan __rcu **slot, struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const struct nft_pktinfo *pkt = (const void *)regs->dx;
	struct rw_call *c = (void *)ri->data;
	const struct rw_site *s;

	rcu_read_lock();
	s = rw_find(rcu_dereference(*slot), (const void *)regs->di);
	if (s) {
		c->mode = s->mode;
		c->value = s->value;
	}
	rcu_read_unlock();
	if (!s)
		return 1;
	c->skb = pkt->skb;
	c->regs = (const void *)regs->si;
	c->hook = pkt->state->hook;
	return 0;
}

/* the rewrite was made: a failed payload write breaks the rule, a failed target drops */
static bool rw_done(const struct rw_call *c)
{
	return c->regs->verdict.code == NFT_CONTINUE;
}

static void rw_publish(struct rw_plan __rcu **slot, struct rw_plan *plan, struct mutex *lock)
{
	struct rw_plan *old;

	old = rcu_replace_pointer(*slot, plan, lockdep_is_held(lock));
	if (old)
		kfree_rcu(old, rcu);
}

static int rw_start(struct rw_probes *p, kretprobe_handler_t entry, kretprobe_handler_t ret)
{
	unsigned int i;
	int err;

	/* nft_compat is loaded on the first iptables-nft rule; a rule added later must be seen */
	request_module("nf_tables");
	request_module("nft_compat");
	for (i = 0; i < RW_NPROBES; i++) {
		p->rp[i] = (struct kretprobe){ .kp.symbol_name = rw_evals[i], .entry_handler = entry,
			.handler = ret, .data_size = sizeof(struct rw_call) };
		p->rps[i] = &p->rp[i];
	}
	err = register_kretprobes(p->rps, RW_NPROBES);
	if (err)
		return err;
	/* probes on module text are disarmed for good once that module unloads */
	for (i = 0; i < RW_NPROBES; i++) {
		p->mod[i] = npu_sfos_hold_module(p->rp[i].kp.addr);
		if (!p->mod[i]) {
			while (i--)
				module_put(p->mod[i]);
			unregister_kretprobes(p->rps, RW_NPROBES);
			return -ENOENT;
		}
	}
	return 0;
}

static void rw_stop(struct rw_probes *p)
{
	unsigned int i;

	unregister_kretprobes(p->rps, RW_NPROBES);
	for (i = 0; i < RW_NPROBES; i++)
		module_put(p->mod[i]);
}

static unsigned long rw_missed(const struct rw_probes *p)
{
	unsigned long n = 0;
	unsigned int i;

	for (i = 0; i < RW_NPROBES; i++)
		n += READ_ONCE(p->rp[i].nmissed);
	return n;
}

#endif

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Which rules of an nn_ruleset can see a packet of a connection the NPU may carry.
 *
 * Out of scope: base chains of LOCAL_IN/LOCAL_OUT of the IP families (offloaded connections are
 * forwarded between hardware paths) and nat chains (they see the first packet of a connection
 * only); rules whose own interface or address match limits them to software-only devices; user
 * chains reached only from out-of-scope rules.
 *
 * First-packet: a rule that cannot match an established or related packet, a rule after a gate of
 * its chain (ct state established,related leave, as fw4's "ct state vmap { established : accept,
 * related : accept }"), and a user chain entered only from first-packet rules or vmap elements.
 * A gate before conntrack (raw priority, ingress, bridge and netdev) sees no ct state and gates
 * nothing. SYN-only: a user chain entered only from rules that match TCP SYN segments.
 *
 * Shared by npu_nft.c and ruleev.
 */
#ifndef NPU_RULE_SCOPE_H
#define NPU_RULE_SCOPE_H

#include "npu_nft.h"

#define NN_FAM_IPV4	0x01
#define NN_FAM_IPV6	0x02
#define NN_FAM_BRIDGE	0x04
#define NN_FAM_NETDEV	0x08
#define NN_FAM_ARP	0x10

static inline unsigned int nn_fams(unsigned char family)
{
	switch (family) {
	case NN_IPV4: return NN_FAM_IPV4;
	case NN_IPV6: return NN_FAM_IPV6;
	case NN_INET: return NN_FAM_IPV4 | NN_FAM_IPV6;
	case NN_BRIDGE: return NN_FAM_BRIDGE;
	case NN_NETDEV: return NN_FAM_NETDEV;
	case NN_ARP: return NN_FAM_ARP;
	}
	return 0;
}

/* the base chain runs before conntrack has looked the packet up */
static inline int nn_before_ct(const struct nn_chain *c)
{
	if (!(nn_fams(c->family) & (NN_FAM_IPV4 | NN_FAM_IPV6)) || c->hook == NN_INGRESS)
		return 1;
	return (c->hook == NN_PRE_ROUTING || c->hook == NN_LOCAL_OUT) && c->priority <= NN_PRI_CONNTRACK;
}

static inline int nn_base_out(const struct nn_chain *c)
{
	return c->type == NN_T_NAT || ((nn_fams(c->family) & (NN_FAM_IPV4 | NN_FAM_IPV6)) &&
				       (c->hook == NN_LOCAL_IN || c->hook == NN_LOCAL_OUT));
}

static inline int nn_rule_out(const struct nn_ruleset *rs, const struct nn_rule *r)
{
	return r->self || rs->chains[r->chain].out;
}

/*
 * Fills the scope results of chains and rules. nft rejects loops, so each monotone pass changes
 * at least one chain and the passes are bounded by the chain count.
 */
static inline void nn_scope(struct nn_ruleset *rs)
{
	unsigned int i, j, pass;
	int changed;

	for (i = 0; i < rs->nchain; i++) {
		struct nn_chain *c = &rs->chains[i];

		c->hooks = c->base ? 1U << c->hook : 0;
		c->fams = c->base ? nn_fams(c->family) : 0;
		c->early = c->base && nn_before_ct(c);
		c->late = c->base && !c->early;
		c->out = c->base ? nn_base_out(c) : 1;
		c->first = c->syn = !c->base;
	}
	/* reachability: hooks, families, before or after conntrack */
	for (pass = 0, changed = 1; changed && pass <= rs->nchain; pass++) {
		changed = 0;
		for (i = 0; i < rs->nrule; i++) {
			const struct nn_rule *r = &rs->rules[i];
			const struct nn_chain *c = &rs->chains[r->chain];

			for (j = 0; j < r->njump; j++) {
				struct nn_chain *t = &rs->chains[rs->jumps[r->jump + j].chain];
				unsigned int h = t->hooks | c->hooks, f = t->fams | c->fams;
				unsigned char e = t->early | c->early, l = t->late | c->late;

				if (t->base || (h == t->hooks && f == t->fams && e == t->early && l == t->late))
					continue;
				t->hooks = h;
				t->fams = f;
				t->early = e;
				t->late = l;
				changed = 1;
			}
		}
	}
	/* scope, first packet, SYN */
	for (pass = 0, changed = 1; changed && pass <= rs->nchain; pass++) {
		changed = 0;
		for (i = 0; i < rs->nchain; i++) {
			const struct nn_chain *c = &rs->chains[i];
			int gated = 0;

			for (j = c->rule; j < c->rule + c->nrule; j++) {
				struct nn_rule *r = &rs->rules[j];
				unsigned int k;

				r->out = nn_rule_out(rs, r);
				r->first = c->first || gated || r->new_only;
				r->syn = c->syn || r->syn_only;
				gated |= r->gate && !c->early;
				for (k = 0; k < r->njump; k++) {
					const struct nn_jump *jp = &rs->jumps[r->jump + k];
					struct nn_chain *t = &rs->chains[jp->chain];

					if (jp->chain == i || t->base)
						continue;
					if (t->out && !r->out) {
						t->out = 0;
						changed = 1;
					}
					if (t->first && !r->first && !jp->first) {
						t->first = 0;
						changed = 1;
					}
					if (t->syn && !r->syn) {
						t->syn = 0;
						changed = 1;
					}
				}
			}
		}
	}
}

/*
 * Ordered fingerprint of what can act on a carried connection: in-scope base chains (hook,
 * priority, type, policy) and in-scope rules with their jump targets. Changes to out-of-scope
 * rules and chains leave it unchanged; anything else changes it. nn_scope ran.
 */
static inline unsigned long long nn_digest(const struct nn_ruleset *rs)
{
	unsigned long long h = NN_SEED;
	unsigned int i, j;

	for (i = 0; i < rs->nchain; i++) {
		const struct nn_chain *c = &rs->chains[i];

		if (c->out)
			continue;
		h = nn_hash(h, &c->id, sizeof(c->id));
		if (c->base) {
			h = nn_hash(h, &c->hook, 1);
			h = nn_hash(h, &c->priority, sizeof(c->priority));
			h = nn_hash(h, &c->type, 1);
			h = nn_hash(h, &c->policy, 1);
		}
		for (j = c->rule; j < c->rule + c->nrule; j++) {
			const struct nn_rule *r = &rs->rules[j];
			unsigned int k;

			if (r->out)
				continue;
			h = nn_hash(h, &r->hash, sizeof(r->hash));
			for (k = 0; k < r->njump; k++) {
				const struct nn_jump *jp = &rs->jumps[r->jump + k];

				h = nn_hash(h, &rs->chains[jp->chain].id, sizeof(rs->chains[0].id));
				h = nn_hash(h, &jp->go, 1);
			}
		}
	}
	h = nn_hash(h, &rs->legacy, 1);
	return nn_hash(h, &rs->blind, 1);
}

#endif

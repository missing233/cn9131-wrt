/* SPDX-License-Identifier: GPL-2.0 */
/* iptables-legacy tables that exist before x_tables is hooked.
 * Loaded table modules (iptable_filter ...) only register templates: a table exists in a netns
 * once something used it. xt_find_table_lock() creates a missing table from its template, so the
 * scan asks xt_find_table() first and never creates one. */
#ifndef XGS_RULEEV_LEGACY_H
#define XGS_RULEEV_LEGACY_H

struct ruleev_xt {
	struct xt_table *(*find)(struct net *net, u8 af, const char *name);
	struct xt_table *(*find_lock)(struct net *net, u8 af, const char *name);
	void (*unlock)(struct xt_table *t);
};

static const struct {
	u8 af;
	const char *name;
} ruleev_legacy_std[] = {
	{ NFPROTO_IPV4, "filter" }, { NFPROTO_IPV4, "mangle" }, { NFPROTO_IPV4, "nat" },
	{ NFPROTO_IPV4, "raw" }, { NFPROTO_IPV4, "security" },
	{ NFPROTO_IPV6, "filter" }, { NFPROTO_IPV6, "mangle" }, { NFPROTO_IPV6, "nat" },
	{ NFPROTO_IPV6, "raw" }, { NFPROTO_IPV6, "security" },
	{ NFPROTO_ARP, "filter" },
};

static inline unsigned int ruleev_legacy_fam(u8 af)
{
	return af == NFPROTO_IPV4 ? NN_FAM_IPV4 : af == NFPROTO_IPV6 ? NN_FAM_IPV6 :
	       af == NFPROTO_ARP ? NN_FAM_ARP : 0;
}

/* a table with no rule: one policy per hook and the error entry */
static inline bool ruleev_legacy_rules(const struct xt_table *t)
{
	return t->private->number > hweight32(t->valid_hooks) + 1;
}

/* note() gets every standard table of net, under its family mutex. Returns the NN_FAM_* of
 * tables that exist but could not be read. */
static inline unsigned int ruleev_legacy_scan(const struct ruleev_xt *x, struct net *net,
					      void (*note)(const struct xt_table *t))
{
	unsigned int i, unknown = 0;
	struct xt_table *t;

	for (i = 0; i < sizeof(ruleev_legacy_std) / sizeof(ruleev_legacy_std[0]); i++) {
		u8 af = ruleev_legacy_std[i].af;

		if (!x->find(net, af, ruleev_legacy_std[i].name))
			continue;
		t = x->find_lock(net, af, ruleev_legacy_std[i].name);
		if (IS_ERR(t)) {	/* the table module is unloading */
			unknown |= ruleev_legacy_fam(af);
			continue;
		}
		note(t);
		x->unlock(t);
		module_put(t->me);
	}
	return unknown;
}

#endif

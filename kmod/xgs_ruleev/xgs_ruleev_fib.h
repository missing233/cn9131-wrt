/* SPDX-License-Identifier: GPL-2.0 */
/* Route fingerprints. The kernel notifies only the first route
 * of a prefix, so one entry per (table, family, dst, src) holds what that route forwards with.
 * Keys and values are compared bytewise: callers zero them before filling. */
#ifndef XGS_RULEEV_FIB_H
#define XGS_RULEEV_FIB_H

#define RULEEV_FIB_SLOTS 1024
#define RULEEV_FIB_BUCKETS 256

struct ruleev_fib_key {
	u32 tb;
	u8 family, dst_len, src_len, pad;
	u32 dst[4];
	u32 src[4];
};

struct ruleev_fib_val {
	u32 gw[4];
	u32 prefsrc[4];
	u32 metric, mtu, flags;
	int oif;
	u8 type, dscp, scope, protocol;
	u8 gw_family, nh_flags, nh_scope, pad;
};

struct ruleev_fib_ent {
	struct ruleev_fib_key k;
	struct ruleev_fib_val v;
	int next;			/* -1 = end of chain */
};

struct ruleev_fib_tab {
	int head[RULEEV_FIB_BUCKETS];
	int free;
	unsigned int used;
	struct ruleev_fib_ent e[RULEEV_FIB_SLOTS];
};

static inline void ruleev_fib_reset(struct ruleev_fib_tab *t)
{
	int i;

	for (i = 0; i < RULEEV_FIB_BUCKETS; i++)
		t->head[i] = -1;
	for (i = 0; i < RULEEV_FIB_SLOTS; i++)
		t->e[i].next = i + 1 < RULEEV_FIB_SLOTS ? i + 1 : -1;
	t->free = 0;
	t->used = 0;
}

static inline int *ruleev_fib_link(struct ruleev_fib_tab *t, const struct ruleev_fib_key *k)
{
	const u32 *w = (const u32 *)k;
	u32 h = 2166136261u;
	unsigned int i;
	int *l;

	for (i = 0; i < sizeof(*k) / 4; i++)
		h = (h ^ w[i]) * 16777619u;
	l = &t->head[(h ^ (h >> 16)) % RULEEV_FIB_BUCKETS];
	while (*l >= 0 && memcmp(&t->e[*l].k, k, sizeof(*k)))
		l = &t->e[*l].next;
	return l;
}

/* store a replaced/added route; returns 0 when it equals the stored one. A full table keeps no
 * new keys and reports a change, so those routes bump as if untracked. */
static inline int ruleev_fib_set(struct ruleev_fib_tab *t, const struct ruleev_fib_key *k,
				 const struct ruleev_fib_val *v)
{
	int *l = ruleev_fib_link(t, k), i = *l;

	if (i >= 0) {
		if (!memcmp(&t->e[i].v, v, sizeof(*v)))
			return 0;
		t->e[i].v = *v;
		return 1;
	}
	if (t->free < 0)
		return 1;
	i = t->free;
	t->free = t->e[i].next;
	t->e[i].k = *k;
	t->e[i].v = *v;
	t->e[i].next = -1;
	*l = i;
	t->used++;
	return 1;
}

static inline void ruleev_fib_forget(struct ruleev_fib_tab *t, const struct ruleev_fib_key *k)
{
	int *l = ruleev_fib_link(t, k), i = *l;

	if (i < 0)
		return;
	*l = t->e[i].next;
	t->e[i].next = t->free;
	t->free = i;
	t->used--;
}

/* a route entry event; v = NULL when the route has no fingerprint. Returns 0 when the event
 * leaves forwarding as stored (no bump). Any other event drops the stored fingerprint, so the
 * next replace of that prefix bumps. */
static inline int ruleev_fib_entry(struct ruleev_fib_tab *t, int replace, const struct ruleev_fib_key *k,
				   const struct ruleev_fib_val *v)
{
	if (replace && v)
		return ruleev_fib_set(t, k, v);
	ruleev_fib_forget(t, k);
	return 1;
}

#endif

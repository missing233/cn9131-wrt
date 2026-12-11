/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPU_DSCPKEEP_TABLE_H
#define NPU_DSCPKEEP_TABLE_H

#define DSCP_BUCKETS 1024
#define DSCP_NONE (-1)

struct dscp_entry {
	struct dscp_entry *next;
	unsigned long ct;
	unsigned long skb;	/* packet that hit a target and has not left yet */
	unsigned int dir;
	int value;
};

struct dscp_table {
	struct dscp_entry *bucket[DSCP_BUCKETS];
	unsigned int count, limit;
	unsigned long full, refreshes;
};

static inline unsigned int dscp_hash(unsigned long ct, unsigned int dir)
{
	return ((ct >> 4) ^ (ct >> 14) ^ dir) & (DSCP_BUCKETS - 1);
}

static inline struct dscp_entry *dscp_find(struct dscp_table *t, unsigned long ct,
				    unsigned int dir)
{
	struct dscp_entry *e;

	for (e = t->bucket[dscp_hash(ct, dir)]; e; e = e->next)
		if (e->ct == ct && e->dir == dir)
			return e;
	return NULL;
}

/* A new forwarded packet: a mark left by a dropped packet at the same address is stale. */
static inline void dscp_enter(struct dscp_table *t, unsigned long ct, unsigned int dir,
		       unsigned long skb)
{
	struct dscp_entry *e = dscp_find(t, ct, dir);

	if (e && e->skb == skb)
		e->skb = 0;
}

/* A DSCP/TOS target returned verdict for skb. The caller supplies allocation and serializes
 * every table operation; a connection perpkt pins is not learned (the caller skips it). */
static inline void dscp_hit(struct dscp_table *t, unsigned long ct, unsigned int dir,
		     unsigned int verdict, unsigned long skb)
{
	struct dscp_entry *e;
	unsigned int bucket;

	/* NF_DROP from skb_ensure_writable: the header was not rewritten. */
	if (verdict != XT_CONTINUE)
		return;
	e = dscp_find(t, ct, dir);
	if (!e) {
		if (t->count == t->limit || !(e = DSCP_ALLOC(sizeof(*e)))) {
			t->full++;
			return;
		}
		e->ct = ct;
		e->dir = dir;
		e->value = DSCP_NONE;
		bucket = dscp_hash(ct, dir);
		e->next = t->bucket[bucket];
		t->bucket[bucket] = e;
		t->count++;
	}
	e->skb = skb;
}

#define DSCP_CHANGED 1

/* A forwarded skb leaves with dsfield after every target ran; DSCP_CHANGED: a learned value
 * changed. */
static inline int dscp_leave(struct dscp_table *t, unsigned long ct, unsigned int dir,
		      unsigned long skb, unsigned char dsfield)
{
	struct dscp_entry *e = dscp_find(t, ct, dir);
	int old;

	if (!e || e->skb != skb)
		return 0;
	e->skb = 0;
	old = e->value;
	e->value = dsfield >> 2;
	if (old == DSCP_NONE || old == e->value)
		return 0;
	t->refreshes++;
	return DSCP_CHANGED;
}

static inline int dscp_lookup(struct dscp_table *t, unsigned long ct, unsigned int dir)
{
	struct dscp_entry *e = dscp_find(t, ct, dir);

	return e ? e->value : DSCP_NONE;
}

static inline void dscp_destroy(struct dscp_table *t, unsigned long ct)
{
	struct dscp_entry **p, *e;
	unsigned int dir;

	for (dir = 0; dir < 2; dir++) {
		p = &t->bucket[dscp_hash(ct, dir)];
		while ((e = *p)) {
			if (e->ct != ct || e->dir != dir) {
				p = &e->next;
				continue;
			}
			*p = e->next;
			DSCP_FREE(e);
			t->count--;
			break;
		}
	}
}

/* A new policy revision: every direction must hit a target again to keep an override. */
static inline void dscp_invalidate(struct dscp_table *t)
{
	struct dscp_entry *e;
	unsigned int i;

	for (i = 0; i < DSCP_BUCKETS; i++)
		for (e = t->bucket[i]; e; e = e->next) {
			e->value = DSCP_NONE;
			e->skb = 0;
		}
}

static inline void dscp_flush(struct dscp_table *t)
{
	struct dscp_entry *e, *next;
	unsigned int i;

	for (i = 0; i < DSCP_BUCKETS; i++) {
		for (e = t->bucket[i]; e; e = next) {
			next = e->next;
			DSCP_FREE(e);
		}
		t->bucket[i] = NULL;
	}
	t->count = 0;
}

#endif

/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPU_TTLKEEP_TABLE_H
#define NPU_TTLKEEP_TABLE_H

/*
 * NPU action word (usfp_mflow_entry_opr.rsvd, usfp-patches/ttl_set.S): bits 0-7 value, bits 8-9 op,
 * bit 10 pre (op before the forwarding decrement, punt when the result is <= 1); 0 = decrement only.
 * Bits 11 and up: the outer word of an IPv4-in-IPv6 tunnel (ttl_outer_word).
 */
#define TTL_OP_SET 1
#define TTL_OP_ADD 2
#define TTL_OP_SUB 3
#define TTL_PRE 0x400
#define TTL_DROP (-1)		/* Linux drops it (ip_forward/ip6_forward hop check) */
#define TTL_PUNT (-2)		/* the NPU hands it to x86 */
#define TTL_NONE (-1)		/* no target hit this direction since the last revision */
#define TTL_UNFIT (-2)		/* the targets hit cannot be expressed as one NPU action */

#define TTL_BUCKETS 1024
#define TTL_HITS 4

/* one TTL/HL target run on a packet: xt_HL mode (0 set, 1 inc, 2 dec), pre = PRE_ROUTING */
struct ttl_hit {
	unsigned char pre, mode, value;
};

struct ttl_entry {
	struct ttl_entry *next;
	unsigned long ct;
	unsigned long skb;	/* packet whose hits are being collected */
	unsigned int dir;
	int action;		/* learned NPU action, TTL_NONE or TTL_UNFIT */
	unsigned int outer;	/* outer word of the tunnel it leaves through */
	int outer_known;	/* outer was set since the last revision */
	int pinned;		/* never offload (unstable rule, unfit, bridged, tunnel header) */
	int held;		/* DONT_OFFLOAD was set here and has to be cleared here */
	unsigned int n;		/* hits of skb; TTL_HITS + 1 = too many */
	struct ttl_hit hit[TTL_HITS];
	unsigned int fit_n;	/* the hit list action was computed from */
	struct ttl_hit fit[TTL_HITS];
};

struct ttl_table {
	struct ttl_entry *bucket[TTL_BUCKETS];
	unsigned int count, limit;
	unsigned long full, refreshes, pins, unfit, holds;
};

/* xt_HL ttl_tg/hl_tg6 */
static inline int ttl_target(unsigned int mode, unsigned int value, int ttl)
{
	if (mode == 0)
		return value;
	if (mode == 1)
		return ttl + value > 255 ? 255 : ttl + (int)value;
	if (mode == 2)
		return ttl < (int)value ? 0 : ttl - (int)value;
	return ttl;
}

/* What Linux forwards for an arriving TTL/hop limit: PRE_ROUTING targets, the hop check and
 * decrement, then FORWARD/POST_ROUTING targets. */
static inline int ttl_linux(const struct ttl_hit *h, unsigned int n, int ttl)
{
	unsigned int i = 0;

	for (; i < n && h[i].pre; i++)
		ttl = ttl_target(h[i].mode, h[i].value, ttl);
	if (ttl <= 1)
		return TTL_DROP;
	ttl--;
	for (; i < n; i++)
		ttl = ttl_target(h[i].mode, h[i].value, ttl);
	return ttl;
}

/* What the patched NPU writes for a routed microflow (usfp-patches/ttl_set.S). */
static inline int ttl_npu(int action, int ttl)
{
	unsigned int value = action & 0xff, op = (action >> 8) & 3;
	int pre = !!(action & TTL_PRE), y;

	action &= 0x7ff;
	if (ttl <= 1)
		return TTL_PUNT;	/* vendor check before the microflow lookup */
	if (!action)
		return ttl - 1;
	y = pre ? ttl : ttl - 1;
	if (op < TTL_OP_ADD)
		y = value;
	else if (op == TTL_OP_ADD)
		y = y + value > 255 ? 255 : y + (int)value;
	else
		y = y < (int)value ? 0 : y - (int)value;
	if (pre) {
		if (y <= 1)
			return TTL_PUNT;
		y--;
	}
	return y;
}

/* The NPU may punt only what Linux drops (or the vendor punts anyway); everything else must match.
 * l: ttl_linux for every arriving TTL. */
static inline int ttl_fits(int action, const short *l)
{
	int ttl, v;

	for (ttl = 0; ttl < 256; ttl++) {
		v = ttl_npu(action, ttl);
		if (v == TTL_PUNT ? ttl > 1 && l[ttl] != TTL_DROP : v != l[ttl])
			return 0;
	}
	return 1;
}

/*
 * An action equal to the hit list on every TTL, or TTL_UNFIT. PRE_ROUTING hits must come first.
 * Each op gets the one value that matches at a probe TTL (the values it cannot tell apart give the
 * same result everywhere): set at 255, add at 2, subtract at 255.
 */
static inline int ttl_fit(const struct ttl_hit *h, unsigned int n)
{
	static const int kinds[] = { 0, TTL_OP_SET << 8, TTL_OP_ADD << 8, TTL_OP_SUB << 8,
		TTL_PRE | TTL_OP_SET << 8, TTL_PRE | TTL_OP_ADD << 8, TTL_PRE | TTL_OP_SUB << 8 };
	short l[256];
	unsigned int i;
	int ttl, value;

	if (n > TTL_HITS)
		return TTL_UNFIT;
	for (i = 1; i < n; i++)
		if (h[i].pre && !h[i - 1].pre)
			return TTL_UNFIT;
	for (ttl = 0; ttl < 256; ttl++)
		l[ttl] = ttl_linux(h, n, ttl);
	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		switch (kinds[i] >> 8 & 3) {
		case 0:
			value = 0;
			break;
		case TTL_OP_SET:
			value = l[255] == TTL_DROP ? 0 : l[255] + !!(kinds[i] & TTL_PRE);
			break;
		case TTL_OP_ADD:
			value = l[2] - 1;
			break;
		default:
			value = l[255] == TTL_DROP ? 255 : 254 - l[255];
			break;
		}
		if (value >= 0 && value <= 255 && ttl_fits(kinds[i] | value, l))
			return kinds[i] | value;
	}
	return TTL_UNFIT;
}

static inline unsigned int ttl_hash(unsigned long ct, unsigned int dir)
{
	return ((ct >> 4) ^ (ct >> 14) ^ dir) & (TTL_BUCKETS - 1);
}

static inline struct ttl_entry *ttl_find(struct ttl_table *t, unsigned long ct, unsigned int dir)
{
	struct ttl_entry *e;

	for (e = t->bucket[ttl_hash(ct, dir)]; e; e = e->next)
		if (e->ct == ct && e->dir == dir)
			return e;
	return NULL;
}

static inline struct ttl_entry *ttl_get(struct ttl_table *t, unsigned long ct, unsigned int dir)
{
	struct ttl_entry *e = ttl_find(t, ct, dir);
	unsigned int bucket;

	if (e)
		return e;
	if (t->count == t->limit || !(e = TTL_ALLOC(sizeof(*e)))) {
		t->full++;
		return NULL;
	}
	e->ct = ct;
	e->dir = dir;
	e->action = TTL_NONE;
	bucket = ttl_hash(ct, dir);
	e->next = t->bucket[bucket];
	t->bucket[bucket] = e;
	t->count++;
	return e;
}

/* A new forwarded packet: hits left by a dropped packet at the same address are stale. */
static inline void ttl_enter(struct ttl_table *t, unsigned long ct, unsigned int dir, unsigned long skb)
{
	struct ttl_entry *e = ttl_find(t, ct, dir);

	if (e && e->skb == skb)
		e->skb = 0;
}

/* A TTL/HL target returned XT_CONTINUE for skb (NF_DROP: the header was not rewritten). The caller
 * supplies allocation and serializes every table operation. */
static inline void ttl_hit(struct ttl_table *t, unsigned long ct, unsigned int dir, unsigned long skb,
		    int pre, unsigned int mode, unsigned int value)
{
	struct ttl_entry *e = ttl_get(t, ct, dir);

	if (!e)
		return;
	if (e->skb != skb) {
		e->skb = skb;
		e->n = 0;
	}
	if (e->n < TTL_HITS)
		e->hit[e->n] = (struct ttl_hit){ .pre = !!pre, .mode = mode, .value = value };
	if (e->n <= TTL_HITS)
		e->n++;
}

#define TTL_CHANGED 1
#define TTL_PINNED 2
#define TTL_UNPINNED 3

static inline int ttl_pin(struct ttl_table *t, struct ttl_entry *e)
{
	if (!e->pinned)
		t->pins++;
	e->pinned = e->held = 1;
	e->skb = 0;
	return TTL_PINNED;
}

/*
 * A forwarded skb leaves after every target ran. pin: the connection may not be offloaded whatever
 * this packet hit (a target ran before conntrack, a tunnel header nobody can tell in advance);
 * pin_hit: only if this packet hit a target (bridged: the NPU does not touch bridged TTLs).
 * outer: outer word of the tunnel it leaves through, < 0 while that is not known (held, released
 * by the first packet that leaves with a word). TTL_PINNED: set DONT_OFFLOAD; TTL_UNPINNED: clear
 * the DONT_OFFLOAD set earlier; TTL_CHANGED: a learned action or the outer word changed.
 */
static inline int ttl_leave(struct ttl_table *t, unsigned long ct, unsigned int dir, unsigned long skb,
		     int pin, int pin_hit, int outer)
{
	struct ttl_entry *e = ttl_find(t, ct, dir);
	int old, hit = e && e->skb == skb, moved;

	if (pin || (hit && pin_hit)) {
		/* full: still pinned, only the later unpin is lost */
		if (!e && !(e = ttl_get(t, ct, dir)))
			return TTL_PINNED;
		return ttl_pin(t, e);
	}
	/* full: the NPU would write the vendor outer hop limit */
	if (!e && outer && !(e = ttl_get(t, ct, dir)))
		return TTL_PINNED;
	if (!e)
		return 0;
	if (outer < 0) {
		t->holds++;
		e->held = 1;
		return TTL_PINNED;
	}
	moved = e->outer_known && e->outer != (unsigned int)outer;
	e->outer = outer;
	e->outer_known = 1;
	if (hit) {
		e->skb = 0;
		if (e->n != e->fit_n || memcmp(e->hit, e->fit, sizeof(e->fit[0]) * (e->n < TTL_HITS ? e->n : TTL_HITS))) {
			e->fit_n = e->n;
			memcpy(e->fit, e->hit, sizeof(e->fit));
			old = e->action;
			e->action = ttl_fit(e->hit, e->n);
			if (e->action == TTL_UNFIT) {
				t->unfit++;
				return ttl_pin(t, e);
			}
			if (old != TTL_NONE && old != e->action) {
				t->refreshes++;
				return TTL_CHANGED;
			}
		}
		if (e->action == TTL_UNFIT)
			return ttl_pin(t, e);
	}
	if (e->held && !e->pinned) {
		e->held = 0;
		return TTL_UNPINNED;
	}
	if (moved) {
		t->refreshes++;
		return TTL_CHANGED;
	}
	return 0;
}

static inline int ttl_pinned(struct ttl_table *t, unsigned long ct)
{
	struct ttl_entry *e = ttl_find(t, ct, 0), *r = ttl_find(t, ct, 1);

	return (e && e->pinned) || (r && r->pinned);
}

/* the action word to program, 0 when nothing was learned */
static inline unsigned int ttl_lookup(struct ttl_table *t, unsigned long ct, unsigned int dir)
{
	struct ttl_entry *e = ttl_find(t, ct, dir);

	if (!e || e->pinned)
		return 0;
	return (e->action > 0 ? e->action : 0) | e->outer;
}

static inline void ttl_destroy(struct ttl_table *t, unsigned long ct)
{
	struct ttl_entry **p, *e;
	unsigned int dir;

	for (dir = 0; dir < 2; dir++) {
		p = &t->bucket[ttl_hash(ct, dir)];
		while ((e = *p)) {
			if (e->ct != ct || e->dir != dir) {
				p = &e->next;
				continue;
			}
			*p = e->next;
			TTL_FREE(e);
			t->count--;
			break;
		}
	}
}

/* A new policy revision: every direction must hit its targets again. */
static inline void ttl_invalidate(struct ttl_table *t)
{
	struct ttl_entry *e;
	unsigned int i;

	for (i = 0; i < TTL_BUCKETS; i++)
		for (e = t->bucket[i]; e; e = e->next) {
			e->action = TTL_NONE;
			e->outer = 0;
			e->outer_known = 0;
			e->skb = 0;
			e->n = e->fit_n = 0;
			e->pinned = 0;	/* held stays: the next packet clears the flag */
		}
}

static inline void ttl_flush(struct ttl_table *t)
{
	struct ttl_entry *e, *next;
	unsigned int i;

	for (i = 0; i < TTL_BUCKETS; i++) {
		for (e = t->bucket[i]; e; e = next) {
			next = e->next;
			TTL_FREE(e);
		}
		t->bucket[i] = NULL;
	}
	t->count = 0;
}
/*
 * NPU outer word, the high part of the ttlkeep action (usfp-patches/ttl_set.S): bit 11 the NPU
 * writes the outer hop limit below instead of 64, bit 12 it is the inner TTL, else bit 13 and
 * bits 16-22 (usfp_mflow_entry_opr.opr_bf.rsvd) are its bits 7 and 0-6.
 */
#define TTL_HL_INNER (-1)	/* the inner TTL (tunnel hop limit 0) */
#define TTL_OUTER 0x800
#define TTL_OUTER_INNER 0x1000
#define TTL_OUTER_B7 0x2000
#define TTL_OUTER_VENDOR 64

static inline unsigned int ttl_outer_word(int hl)
{
	if (hl == TTL_HL_INNER)
		return TTL_OUTER | TTL_OUTER_INNER;
	if (hl == TTL_OUTER_VENDOR)
		return 0;
	return TTL_OUTER | (hl & 0x80 ? TTL_OUTER_B7 : 0) | (unsigned int)(hl & 0x7f) << 16;
}

#endif

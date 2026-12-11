/* SPDX-License-Identifier: GPL-2.0 */
/*
 * perpkt: which nf_tables rule elements act per packet, and the connections they keep on the host.
 * An element is per packet by nn_level (rule_level.h), unless it is a rewrite the NPU applies
 * itself (registered: npu_perpkt_offloadable). The first per-packet element of a rule decides: a
 * packet that reaches it may behave differently from the packets before it, so its connection is
 * pinned (DONT_OFFLOAD) on the spot. It is observed at its own eval or, when nft_do_chain inlines
 * it, at the closest expression before it that has one; with none, every connection of the family.
 */
#ifndef NPU_PERPKT_TABLE_H
#define NPU_PERPKT_TABLE_H

#include "perpkt_release.h"
#include "npu_nft.h"
#include "rule_level.h"
#include "rule_scope.h"

/*
 * First-packet mark (mwan3 balancing): "-m mark --mark 0/M ... -m statistic -j MARK --set-xmark
 * V/W" decides once per connection when W lies in M, V sets bits only inside W, and the same
 * family saves W to the connmark and restores it into the mark (CONNMARK, no shift): from the
 * second packet on the restored bits fail the gate.
 */
#define PP_CONNMARK_MAX 16

struct pp_markinfo {
	unsigned int nsave, nrestore;
	unsigned int save[PP_CONNMARK_MAX], restore[PP_CONNMARK_MAX];
};

/* a connection-level CONNMARK rule; mode 1 = --save-mark, 2 = --restore-mark */
static inline void pp_note_connmark(struct pp_markinfo *mi, unsigned int mode, unsigned int nfmask,
			     unsigned int ctmask, unsigned int shift_bits)
{
	unsigned int bits = nfmask & ctmask;

	if (shift_bits || !bits)
		return;
	if (mode == 1 && mi->nsave < PP_CONNMARK_MAX)
		mi->save[mi->nsave++] = bits;
	else if (mode == 2 && mi->nrestore < PP_CONNMARK_MAX)
		mi->restore[mi->nrestore++] = bits;
}

static inline int pp_bits_covered(const unsigned int *m, unsigned int n, unsigned int bits)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if ((m[i] & bits) == bits)
			return 1;
	return 0;
}

/* gate: OR of the masks of "-m mark --mark 0/mask" (not inverted) in the rule; MARK V/W */
static inline int pp_first_packet_mark(const struct pp_markinfo *mi, unsigned int gate,
				unsigned int value, unsigned int wmask)
{
	return wmask && !(wmask & ~gate) && (value & wmask) && !(value & ~wmask) &&
	       pp_bits_covered(mi->save, mi->nsave, wmask) &&
	       pp_bits_covered(mi->restore, mi->nrestore, wmask);
}

/* ---- classification of nn_ruleset expressions ---- */

#define PP_NAMELEN	32

struct pp_ctx {
	int tc_mark;			/* filled by pp_scan from netdev chains, or'ed with the caller's */
	char (*learned)[PP_NAMELEN];	/* rewrites the NPU applies itself */
	unsigned int nlearned;
	struct pp_markinfo mi[2];	/* IPv4, IPv6; filled by pp_scan */
};

/* nn_level, with a rewrite the NPU does not apply taken as per packet */
enum { PP_CONN = NN_LV_CONN, PP_PKT = NN_LV_PKT, PP_LEARNED = NN_LV_RW, PP_STAT = NN_LV_RAND,
       PP_COUNTER = NN_LV_COUNT };

static inline int pp_learned(const struct pp_ctx *c, const char *name)
{
	unsigned int i;

	for (i = 0; name && i < c->nlearned; i++)
		if (c->learned[i][0] && !strcmp(c->learned[i], name))
			return 1;
	return 0;
}

/* PP_* class of expression i of rule r */
static inline int pp_class(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int i, const struct pp_ctx *c)
{
	int k = nn_level(rs, r, i, c->tc_mark);
	struct nn_rw w;

	if (k != NN_LV_RW)
		return k;
	nn_rewrite(rs, r, i, &w);
	return pp_learned(c, nn_rw_names[w.kind]) ? PP_LEARNED : PP_PKT;
}

/* a rule without a verdict or an action: it only counts, and is meant to count every packet */
static inline int pp_counts(const struct nn_ruleset *rs, const struct nn_rule *r)
{
	const struct nn_expr *x = nn_rule_x(rs, r);
	unsigned int i, counter = 0;

	for (i = 0; i < r->nexpr; i++) {
		const struct nn_expr *e = &x[i];

		if (e->kind == NN_SET || e->kind == NN_TARGET || e->kind == NN_UNKNOWN ||
		    ((e->kind == NN_IMMEDIATE || e->kind == NN_LOOKUP) && e->dreg == 0))
			return 0;
		if (e->kind == NN_STMT) {
			if (strcmp(e->name, "counter"))
				return 0;
			counter = 1;
		}
	}
	return counter;
}

/* "mark & M == 0": the mask M, 0 when e is not such a test */
static inline unsigned int pp_mark_gate(const struct nn_rule *r, const struct nn_expr *x, const struct nn_expr *e)
{
	const struct nn_expr *s = nn_src(r, x, e);

	if (e->kind == NN_MATCH && !strcmp(e->name, "mark") && e->rev == 1 && e->infolen >= 9)
		return nn_u32(e->info) || ((const unsigned char *)e->info)[8] ? 0 : nn_u32((const unsigned char *)e->info + 4);
	if (e->kind != NN_CMP || e->op != NN_CMP_EQ || e->len != 4 || e->xform || nn_u32(e->data) ||
	    !nn_is_load(s, "meta", NN_META_MARK))
		return 0;
	return nn_u32(e->mask);
}

/* the mark write of the rule as MARK --set-xmark V/W; 0 none or not of that form */
static inline int pp_mark_write(const struct nn_rule *r, const struct nn_expr *x, unsigned int *v, unsigned int *w)
{
	unsigned int i, n = 0;

	for (i = 0; i < r->nexpr; i++) {
		const struct nn_expr *e = &x[i], *s = nn_src(r, x, e);

		if (e->kind == NN_TARGET && !strcmp(e->name, "MARK") && e->rev == 2 && e->infolen >= 8) {
			*v = nn_u32(e->info);
			*w = nn_u32((const unsigned char *)e->info + 4);
			n++;
		} else if (e->kind == NN_SET && !strcmp(e->name, "meta") && e->key == NN_META_MARK) {
			/* meta mark set mark and ~W xor V, or a constant */
			if (!s || e->xform || !(nn_is_load(s, "meta", NN_META_MARK) || s->kind == NN_IMMEDIATE))
				return 0;
			*w = s->kind == NN_IMMEDIATE ? ~0U : ~nn_u32(e->mask);
			*v = s->kind == NN_IMMEDIATE ? nn_u32(s->data) : nn_u32(e->xor);
			n++;
		}
	}
	return n == 1;
}

/* the connmark save or restore of a connection-level rule into mi */
static inline void pp_rule_connmark(const struct nn_rule *r, const struct nn_expr *x, struct pp_markinfo *mi)
{
	unsigned int i, mode, nf, ctm, shift;

	for (i = 0; i < r->nexpr; i++) {
		const struct nn_expr *e = &x[i], *s = nn_src(r, x, e);
		const unsigned char *in = e->info;

		if (e->kind == NN_TARGET && !strcmp(e->name, "CONNMARK") && e->rev >= 1 && e->rev <= 3 &&
		    e->infolen >= (e->rev > 1 ? 15U : 13U)) {
			/* tginfo1: ctmark, ctmask, nfmask, mode; tginfo2: ..., shift_dir, shift_bits, mode;
			 * tginfo3 (set-dscpmark, the revision iptables picks here): tginfo2, func */
			mode = e->rev > 1 ? in[14] : in[12];
			shift = e->rev > 1 ? in[13] : 0;
			ctm = nn_u32(in + 4);
			nf = nn_u32(in + 8);
		} else if (e->kind == NN_SET && s && !e->xform &&
			   ((!strcmp(e->name, "ct") && e->key == NN_CT_MARK && nn_is_load(s, "meta", NN_META_MARK)) ||
			    (!strcmp(e->name, "meta") && e->key == NN_META_MARK && nn_is_load(s, "ct", NN_CT_MARK)))) {
			/* ct mark set mark and W; meta mark set ct mark and W */
			mode = e->name[0] == 'c' ? 1 : 2;
			shift = 0;
			ctm = ~0U;
			nf = nn_u32(e->mask);
		} else {
			continue;
		}
		/* a restore must run for every packet */
		if (mode == 2 && r->first)
			continue;
		pp_note_connmark(mi, mode, nf, ctm, shift);
	}
}

/* the mwan3 first-packet mark holds for the rule in every family it sees */
static inline int pp_rule_fpm(const struct nn_ruleset *rs, const struct nn_rule *r, const struct pp_ctx *c)
{
	const struct nn_expr *x = nn_rule_x(rs, r);
	unsigned int i, gate = 0, v, w, f = nn_rule_fams(rs, r);

	for (i = 0; i < r->nexpr; i++)
		gate |= pp_mark_gate(r, x, &x[i]);
	if (!pp_mark_write(r, x, &v, &w))
		return 0;
	return (!(f & NN_FAM_IPV4) || pp_first_packet_mark(&c->mi[0], gate, v, w)) &&
	       (!(f & NN_FAM_IPV6) || pp_first_packet_mark(&c->mi[1], gate, v, w));
}

/*
 * The first per-packet element of a rule, -1 none. A rule that only first packets or only SYN
 * segments reach is handled before its connection can be offloaded (fw4 syn_flood, MSS clamping,
 * rules behind the ct state gate), unless it carries a rewrite the NPU would repeat on every
 * packet. A random choice is per packet unless it is the mwan3 first-packet mark.
 */
static inline int pp_rule_elem(const struct nn_ruleset *rs, const struct nn_rule *r, const struct pp_ctx *c)
{
	int first = r->first || r->syn, learned = 0, pkt = 0, counts, fpm = 0;
	unsigned int i;

	for (i = 0; i < r->nexpr; i++) {
		int k = pp_class(rs, r, i, c);

		learned |= k == PP_LEARNED;
		pkt |= k == PP_PKT;
	}
	if (first && !learned)
		return -1;
	if (!pkt)
		fpm = pp_rule_fpm(rs, r, c);
	counts = pp_counts(rs, r);
	for (i = 0; i < r->nexpr; i++) {
		int k = pp_class(rs, r, i, c);

		if (k == PP_PKT || (k == PP_LEARNED && first) || (k == PP_STAT && !fpm) || (k == PP_COUNTER && counts))
			return i;
	}
	return -1;
}

/* ---- the sites of a rule set ---- */

struct pp_found {
	unsigned int rule;		/* index in rs->rules, NN_NONE: a reason for whole families */
	unsigned int elem;		/* the per-packet expression, rule-relative */
	unsigned int probe;		/* the expression observed, rule-relative; NN_NONE: every packet of fams */
	unsigned char fams;		/* NN_FAM_IPV4/IPV6 */
	unsigned char early;		/* reached before conntrack */
	unsigned char queue;		/* observed at the queue itself (perpkt_release.h) */
	const char *name;		/* expression type, xt extension, or "legacy"/"walk" */
};

/* chains before or after the IP hooks see packets the NPU carries without them */
static inline int pp_outside_ip_hooks(const struct nn_chain *c)
{
	return (c->fams & NN_FAM_NETDEV) || (c->hooks & (1U << NN_INGRESS | 1U << NN_EGRESS));
}

/*
 * Calls fn for every site of rs (NULL: the walk failed) and returns their number. c->learned is
 * the caller's; tc_mark is or'ed with the netdev and ingress mark writers; mi is filled.
 */
static inline unsigned int pp_scan(const struct nn_ruleset *rs, struct pp_ctx *c,
				   void (*fn)(void *arg, const struct pp_found *f), void *arg)
{
	struct pp_found f;
	unsigned int i, j, n = 0, legacy;

	memset(c->mi, 0, sizeof(c->mi));
	if (!rs || rs->legacy & NN_FAM_IP) {
		f = (struct pp_found){ .rule = NN_NONE, .elem = NN_NONE, .probe = NN_NONE,
				       .fams = rs ? rs->legacy & NN_FAM_IP : NN_FAM_IP, .name = rs ? "legacy" : "walk" };
		fn(arg, &f);
		n++;
		if (!rs)
			return n;
	}
	legacy = rs->legacy & NN_FAM_IP;
	for (i = 0; i < rs->nrule; i++) {
		const struct nn_rule *r = &rs->rules[i];
		const struct nn_expr *x = nn_rule_x(rs, r);

		if (!pp_outside_ip_hooks(&rs->chains[r->chain]))
			continue;
		for (j = 0; j < r->nexpr; j++)
			if ((x[j].kind == NN_SET && !strcmp(x[j].name, "meta") && x[j].key == NN_META_MARK) ||
			    (x[j].kind == NN_TARGET && (!strcmp(x[j].name, "MARK") || !strcmp(x[j].name, "CONNMARK"))))
				c->tc_mark = 1;
	}
	for (i = 0; i < rs->nrule; i++) {
		const struct nn_rule *r = &rs->rules[i];
		unsigned int fams = nn_rule_fams(rs, r);

		if (r->out || !fams)
			continue;
		for (j = 0; j < r->nexpr; j++)
			if (pp_class(rs, r, j, c) != PP_CONN && pp_class(rs, r, j, c) != PP_COUNTER)
				break;
		if (j < r->nexpr)
			continue;
		if (fams & NN_FAM_IPV4)
			pp_rule_connmark(r, nn_rule_x(rs, r), &c->mi[0]);
		if (fams & NN_FAM_IPV6)
			pp_rule_connmark(r, nn_rule_x(rs, r), &c->mi[1]);
	}
	for (i = 0; i < rs->nrule; i++) {
		const struct nn_rule *r = &rs->rules[i];
		const struct nn_chain *ch = &rs->chains[r->chain];
		const struct nn_expr *x = nn_rule_x(rs, r);
		int e;

		f.fams = nn_rule_fams(rs, r) & ~legacy;
		if (r->out || !f.fams || (e = pp_rule_elem(rs, r, c)) < 0)
			continue;
		f.rule = i;
		f.elem = e;
		f.probe = pp_outside_ip_hooks(ch) ? NN_NONE : nn_probe(x, e);
		f.early = ch->early;
		f.queue = f.probe == f.elem && !ch->early && nn_is_queue(&x[e]);
		f.name = x[e].name;
		fn(arg, &f);
		n++;
	}
	return n;
}

/*
 * The raw table runs before conntrack, so a packet that reaches a probe site there has no
 * connection yet. The site is held for that packet (per CPU, by skb, the first site wins) and
 * recorded once conntrack has attached the connection; every PREROUTING pass starts empty, so
 * a packet dropped in raw leaves nothing behind for the next one.
 */
struct pp_early {
	unsigned long skb;
	int site;
};

static inline void pp_early_begin(struct pp_early *e)
{
	e->skb = 0;
}

static inline void pp_early_note(struct pp_early *e, unsigned long skb, int site)
{
	if (e->skb != skb) {
		e->skb = skb;
		e->site = site;
	}
}

/* the held site of this packet, or -1 */
static inline int pp_early_take(struct pp_early *e, unsigned long skb)
{
	int site = e->skb == skb ? e->site : -1;

	e->skb = 0;
	return site;
}

/*
 * Pinned connections. gen identifies the per-packet rule set; a hit records the probe site and
 * gen per direction. A connection stays pinned while a direction hit under the current gen, or
 * hit under an older one and has not passed the host since. It is released after both are
 * settled without a hit. A hit at an NFQUEUE target is kept apart (q, perpkt_release.h): it
 * holds the connection until the rules stop queueing it.
 * The caller supplies allocation and serializes every operation.
 */
#define PP_BUCKETS 1024

struct pp_entry {
	struct pp_entry *next;
	unsigned long ct;
	unsigned int hit[2];	/* gen of the last hit, 0 none */
	unsigned int seen[2];	/* gen of the last packet that left the host */
	int site[2];
	struct pp_rel q;	/* hits at an NFQUEUE target */
	int qsite[2];
};

struct pp_table {
	struct pp_entry *bucket[PP_BUCKETS];
	unsigned int count, limit, gen;
	unsigned long full, pins;
	int overflow;		/* a pin found the table full during this gen */
};

static inline unsigned int pp_hash(unsigned long ct)
{
	return ((ct >> 4) ^ (ct >> 14)) & (PP_BUCKETS - 1);
}

static inline struct pp_entry *pp_find(struct pp_table *t, unsigned long ct)
{
	struct pp_entry *e;

	for (e = t->bucket[pp_hash(ct)]; e; e = e->next)
		if (e->ct == ct)
			return e;
	return 0;
}

/* the record of ct, added when missing; 0 = table full (still pinned) */
static inline struct pp_entry *pp_get(struct pp_table *t, unsigned long ct)
{
	struct pp_entry *e = pp_find(t, ct);
	unsigned int b;

	if (!e) {
		if (t->count == t->limit || !(e = PP_ALLOC(sizeof(*e)))) {
			t->full++;
			t->overflow = 1;
			return 0;
		}
		e->ct = ct;
		b = pp_hash(ct);
		e->next = t->bucket[b];
		t->bucket[b] = e;
		t->count++;
		t->pins++;
	}
	return e;
}

/* a packet of ct reached probe site in direction dir; 0 = table full (still pinned) */
static inline int pp_hit(struct pp_table *t, unsigned long ct, unsigned int dir, int site)
{
	struct pp_entry *e = pp_get(t, ct);

	if (!e)
		return 0;
	e->hit[dir] = t->gen;
	e->site[dir] = site;
	return 1;
}

/* the same for a site that is an NFQUEUE target */
static inline int pp_hit_queue(struct pp_table *t, unsigned long ct, unsigned int dir, int site)
{
	struct pp_entry *e = pp_get(t, ct);

	if (!e)
		return 0;
	pp_rel_hit(&e->q, dir, t->gen);
	e->qsite[dir] = site;
	return 1;
}

/* a queue returned a packet of ct with a verdict that lets it continue */
static inline void pp_back(struct pp_table *t, unsigned long ct, unsigned int dir)
{
	struct pp_entry *e = pp_find(t, ct);

	if (e)
		pp_rel_reinject(&e->q, dir);
}

#define PP_NONE 0
#define PP_KEEP 1
#define PP_UNPIN 2

static inline void pp_unlink(struct pp_table *t, struct pp_entry *e)
{
	struct pp_entry **p = &t->bucket[pp_hash(e->ct)];

	while (*p != e)
		p = &(*p)->next;
	*p = e->next;
	PP_FREE(e);
	t->count--;
}

/* a packet of ct leaves the host in direction dir, after every table ran; touched: it reached
 * an NFQUEUE target on the way (pp_touch) */
static inline int pp_leave(struct pp_table *t, unsigned long ct, unsigned int dir, int touched)
{
	struct pp_entry *e = pp_find(t, ct);
	unsigned int d;

	if (!e)
		return PP_NONE;
	e->seen[dir] = t->gen;
	if (!pp_rel_leave(&e->q, dir, t->gen, touched))
		return PP_KEEP;
	for (d = 0; d < 2; d++)
		if (e->hit[d] == t->gen || (e->hit[d] && e->seen[d] != t->gen))
			return PP_KEEP;
	pp_unlink(t, e);
	return PP_UNPIN;
}

static inline int pp_pinned(struct pp_table *t, unsigned long ct)
{
	return t->overflow || pp_find(t, ct);
}

static inline void pp_destroy(struct pp_table *t, unsigned long ct)
{
	struct pp_entry *e = pp_find(t, ct);

	if (e)
		pp_unlink(t, e);
}

/* the per-packet rule set changed: every pin is checked again by the next packets */
static inline void pp_new_gen(struct pp_table *t)
{
	if (!++t->gen)
		t->gen = 1;
	t->overflow = 0;
}

/* pins per probe site under the current gen */
static inline void pp_count(struct pp_table *t, unsigned int *pins, unsigned int nsites)
{
	struct pp_entry *e;
	unsigned int i, d;

	for (i = 0; i < PP_BUCKETS; i++)
		for (e = t->bucket[i]; e; e = e->next)
			for (d = 0; d < 2; d++) {
				if (e->hit[d] == t->gen && e->site[d] >= 0 && (unsigned int)e->site[d] < nsites &&
				    (d == 0 || e->site[1] != e->site[0] || e->hit[0] != t->gen))
					pins[e->site[d]]++;
				if (e->q.hit[d] == t->gen && e->qsite[d] >= 0 && (unsigned int)e->qsite[d] < nsites &&
				    (d == 0 || e->qsite[1] != e->qsite[0] || e->q.hit[0] != t->gen))
					pins[e->qsite[d]]++;
			}
}

static inline void pp_flush(struct pp_table *t)
{
	struct pp_entry *e, *next;
	unsigned int i;

	for (i = 0; i < PP_BUCKETS; i++) {
		for (e = t->bucket[i]; e; e = next) {
			next = e->next;
			PP_FREE(e);
		}
		t->bucket[i] = 0;
	}
	t->count = 0;
}

#endif

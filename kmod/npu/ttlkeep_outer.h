/* SPDX-License-Identifier: GPL-2.0 */
#ifndef NPU_TTLKEEP_OUTER_H
#define NPU_TTLKEEP_OUTER_H

/*
 * The hop limit Linux leaves in the IPv6 header of an IPv4-in-IPv6 tunnel (ip6tnl), worked out
 * from the nf_tables rule set. The outer packet is locally generated: no input device, protocol 4,
 * the tunnel's addresses, the underlay as output device. It runs every ip6 and inet base chain of
 * OUTPUT, then of POSTROUTING, in priority order; accept ends one base chain only. nat chains are
 * left out (they write no hop limit). What a rule tests and cannot be told from that (marks,
 * conntrack, rates, sets read only by name) is followed both ways; the answer holds only if every
 * way ends with the same hop limit. Drops, queues and expressions not modelled give no answer.
 * The mark starts as the inner packet's (ip6tnl keeps it). A route chain that leaves it changed
 * routes the packet again (ip6_route_me_harder): the way gives an answer only if the mark is known
 * there and routes the outer packet as the tunnel did (ttl_tun.route).
 * The includer serializes calls (one work area). ttlkeep_table.h comes first.
 */
#include "npu_nft.h"
#include "rule_scope.h"

#define TTL_HL_UNKNOWN (-2)	/* differs between packets, or an expression this does not model */

#define TTL_EV_DEPTH 16		/* NFT_JUMP_STACK_SIZE */
#define TTL_EV_FORKS 32
#define TTL_EV_STEPS 65536
#define TTL_EV_BASES 32		/* base chains per hook */
#define TTL_EV_HDR 40
#define TTL_EV_REGB (NN_REGS * 4)

struct ttl_tun {
	unsigned char saddr[16], daddr[16];
	const char *out;	/* underlay name, NULL unknown */
	unsigned int oif;	/* its ifindex */
	int hops;		/* tunnel hop limit, TTL_HL_INNER for 0 */
	unsigned int mark;	/* skb mark of the inner packet */
	/* 1: the outer packet with this mark is routed out the same way as by ip6_tnl_xmit */
	int (*route)(const struct ttl_tun *tun, unsigned int mark);
};

struct ttl_frame {
	unsigned int chain, rule;
};

struct ttl_path {
	unsigned char stage;		/* 0 OUTPUT, 1 POSTROUTING */
	unsigned char reroute;		/* a route chain changed a routing key: the POSTROUTING device is not known */
	unsigned char rekey;		/* this base chain wrote an address */
	unsigned char mknown, mknown0;	/* the mark is known, now and when the base chain was entered */
	unsigned int mark, mark0;
	unsigned char done;		/* left the last base chain */
	short hl, hl0;			/* now, and when the base chain was entered */
	unsigned int base, chain, rule, expr, sp;
	struct ttl_frame stack[TTL_EV_DEPTH];
	unsigned char reg[TTL_EV_REGB], known[TTL_EV_REGB];
	unsigned char hdr[TTL_EV_HDR], hknown[TTL_EV_HDR];
};

struct ttl_ev {
	const struct nn_ruleset *rs;
	const struct ttl_tun *tun;
	unsigned int bases[2][TTL_EV_BASES], nbase[2];
	unsigned int steps, nforks;
	struct ttl_path forks[TTL_EV_FORKS];
	struct ttl_path tmp;		/* ttl_ev_quiet */
};

enum { TTL_GO, TTL_NO, TTL_MAYBE, TTL_JUMPED, TTL_UNK, TTL_END };

static int ttl_ev_fork(struct ttl_ev *ev, const struct ttl_path *p)
{
	if (ev->nforks == TTL_EV_FORKS)
		return 0;
	ev->forks[ev->nforks++] = *p;
	return 1;
}

static void ttl_ev_store(struct ttl_path *p, unsigned int dreg, const void *v, unsigned int len, int known)
{
	unsigned int i;

	for (i = 0; i < len && dreg * 4 + i < TTL_EV_REGB; i++) {
		p->reg[dreg * 4 + i] = known ? ((const unsigned char *)v)[i] : 0;
		p->known[dreg * 4 + i] = known;
	}
}

/* sreg holds len known bytes */
static int ttl_ev_have(const struct ttl_path *p, unsigned int sreg, unsigned int len)
{
	unsigned int i;

	if (sreg == NN_NOREG || sreg * 4 + len > TTL_EV_REGB)
		return 0;
	for (i = 0; i < len; i++)
		if (!p->known[sreg * 4 + i])
			return 0;
	return 1;
}

/* the device the outer packet leaves through is known here */
static int ttl_ev_out_known(const struct ttl_ev *ev, const struct ttl_path *p)
{
	return ev->tun->out && !(p->stage && p->reroute);
}

static void ttl_ev_load(const struct ttl_ev *ev, struct ttl_path *p, const struct nn_expr *e)
{
	unsigned char v[NN_DATA] = { 0 };
	unsigned int i, known = 0;

	if (!strcmp(e->name, "payload") && e->base == NN_PL_NETWORK && e->offset + e->len <= TTL_EV_HDR) {
		for (i = 0; i < e->len; i++) {
			unsigned int o = e->offset + i;

			p->reg[e->dreg * 4 + i] = p->hdr[o];
			p->known[e->dreg * 4 + i] = o == 7 ? p->hl >= 0 : p->hknown[o];
			if (o == 7 && p->hl >= 0)
				p->reg[e->dreg * 4 + i] = p->hl;
		}
		return;
	}
	if (!strcmp(e->name, "meta")) {
		known = 1;
		switch (e->key) {
		case NN_META_NFPROTO:
			v[0] = NN_IPV6;
			break;
		case NN_META_L4PROTO:
			v[0] = 4;	/* IPPROTO_IPIP */
			break;
		case NN_META_PROTOCOL:
			v[0] = 0x86;	/* ETH_P_IPV6, network order */
			v[1] = 0xdd;
			break;
		case NN_META_IIF:
		case NN_META_IIFNAME:
			break;		/* no input device: 0 and "" */
		case NN_META_OIF:
			known = ttl_ev_out_known(ev, p);
			if (known)
				memcpy(v, &ev->tun->oif, 4);
			break;
		case NN_META_MARK:
			known = p->mknown;
			memcpy(v, &p->mark, 4);
			break;
		case NN_META_OIFNAME:
			known = ttl_ev_out_known(ev, p);
			if (known)
				strncpy((char *)v, ev->tun->out, 16);
			break;
		default:
			known = 0;
		}
	}
	ttl_ev_store(p, e->dreg, v, e->len, known);
}

static void ttl_ev_bitwise(struct ttl_path *p, const struct nn_expr *e)
{
	unsigned char v[NN_DATA];
	unsigned int i;

	if (e->op != NN_BITWISE_BOOL || e->sreg * 4 + e->len > TTL_EV_REGB || e->dreg * 4 + e->len > TTL_EV_REGB) {
		ttl_ev_store(p, e->dreg, v, e->len, 0);
		return;
	}
	for (i = 0; i < e->len; i++) {
		unsigned char k = p->known[e->sreg * 4 + i] || !e->data[i];

		v[i] = (p->reg[e->sreg * 4 + i] & e->data[i]) ^ e->data2[i];
		p->reg[e->dreg * 4 + i] = v[i];
		p->known[e->dreg * 4 + i] = k;
	}
}

static int ttl_ev_cmp(const struct ttl_path *p, const struct nn_expr *e)
{
	const unsigned char *v = &p->reg[e->sreg * 4];
	int d;

	if (!ttl_ev_have(p, e->sreg, e->len))
		return TTL_MAYBE;
	if (e->kind == NN_RANGE) {
		d = memcmp(e->data, v, e->len) <= 0 && memcmp(v, e->data2, e->len) <= 0;
		return (e->op == NN_CMP_EQ ? d : !d) ? TTL_GO : TTL_NO;
	}
	d = memcmp(v, e->data, e->len);
	switch (e->op) {
	case NN_CMP_EQ: d = !d; break;
	case NN_CMP_NEQ: d = !!d; break;
	case NN_CMP_LT: d = d < 0; break;
	case NN_CMP_LTE: d = d <= 0; break;
	case NN_CMP_GT: d = d > 0; break;
	case NN_CMP_GTE: d = d >= 0; break;
	default: return TTL_UNK;
	}
	return d ? TTL_GO : TTL_NO;
}

static int ttl_ev_verdict(struct ttl_ev *ev, struct ttl_path *p, int code, unsigned int target);

/* the path continues after the rule (it did not match) */
static void ttl_ev_next_rule(struct ttl_path *p)
{
	p->rule++;
	p->expr = 0;
}

static int ttl_ev_lookup(struct ttl_ev *ev, struct ttl_path *p, const struct nn_expr *e)
{
	const struct nn_ruleset *rs = ev->rs;
	const struct nn_set *s;
	const unsigned char *k = &p->reg[e->sreg * 4];
	struct ttl_path q;
	unsigned int i, el;
	int hit;

	if (e->set == NN_NONE || e->sreg == NN_NOREG)
		return TTL_UNK;
	s = &rs->sets[e->set];
	if (s->klen <= NN_DATA && s->read && !s->partial && ttl_ev_have(p, e->sreg, s->klen)) {
		if (e->dreg == NN_NOREG) {
			hit = nn_set_has(rs, s, k);
			return hit < 0 ? TTL_MAYBE : hit != !!(e->flags & NN_LOOKUP_INV) ? TTL_GO : TTL_NO;
		}
		if (!(s->flags & NN_SET_INTERVAL)) {
			el = nn_map_elem(rs, s, k);
			if (el == NN_NONE)
				return TTL_NO;
			if (e->dreg == 0)
				return ttl_ev_verdict(ev, p, rs->elems[el].verdict, rs->elems[el].chain);
			ttl_ev_store(p, e->dreg, rs->elems[el].data, s->dlen < NN_DATA ? s->dlen : NN_DATA, 1);
			return TTL_GO;
		}
	}
	if (e->dreg != 0) {
		if (e->dreg != NN_NOREG)
			ttl_ev_store(p, e->dreg, k, s->dlen < NN_DATA ? s->dlen : NN_DATA, 0);
		return TTL_MAYBE;
	}
	/* verdict map, key not known: every element, and no element */
	if (!s->read || s->partial)
		return TTL_UNK;
	for (i = 0; i < s->nelem; i++) {
		q = *p;
		if (ttl_ev_verdict(ev, &q, rs->elems[s->elem + i].verdict, rs->elems[s->elem + i].chain) == TTL_UNK ||
		    !ttl_ev_fork(ev, &q))
			return TTL_UNK;
	}
	return TTL_NO;
}

static int ttl_ev_set(struct ttl_path *p, const struct nn_expr *e)
{
	int have = e->sreg != NN_NOREG && e->sreg * 4 + e->len <= TTL_EV_REGB;
	unsigned int i, o;

	if (!strcmp(e->name, "meta")) {
		if (e->key == NN_META_MARK) {
			p->mknown = ttl_ev_have(p, e->sreg, 4);	/* nft_meta_set_eval: a u32 */
			if (p->mknown)
				memcpy(&p->mark, &p->reg[e->sreg * 4], 4);
		}
		return TTL_GO;
	}
	if (strcmp(e->name, "payload") || e->base != NN_PL_NETWORK)
		return TTL_GO;	/* ct state, the inner header, options */
	for (i = 0; i < e->len; i++) {
		o = e->offset + i;
		if (o == 7) {
			p->hl = have && p->known[e->sreg * 4 + i] ? p->reg[e->sreg * 4 + i] : TTL_HL_UNKNOWN;
			continue;
		}
		p->rekey = 1;	/* addresses, traffic class, flow label */
		if (o < TTL_EV_HDR) {
			p->hknown[o] = have && p->known[e->sreg * 4 + i];
			p->hdr[o] = p->hknown[o] ? p->reg[e->sreg * 4 + i] : 0;
		}
	}
	return TTL_GO;
}

#define TTL_CONNMARK_RESTORE 2	/* XT_CONNMARK_RESTORE */

/* "hl" match data (ip6t_hl.h) */
enum { TTL_HLM_EQ, TTL_HLM_NE, TTL_HLM_LT, TTL_HLM_GT };

static int ttl_ev_compat(struct ttl_path *p, const struct nn_expr *e)
{
	static const char *const passive[] = { "DSCP", "TOS", "CLASSIFY", "LOG", "NFLOG", "CHECKSUM" };
	const unsigned char *in = e->info;
	unsigned int i;

	if (e->kind == NN_MATCH) {
		if (!strcmp(e->name, "comment"))
			return TTL_GO;
		if (strcmp(e->name, "hl") || e->infolen < 2 || p->hl < 0)
			return TTL_MAYBE;
		switch (in[0]) {
		case TTL_HLM_EQ: return p->hl == in[1] ? TTL_GO : TTL_NO;
		case TTL_HLM_NE: return p->hl != in[1] ? TTL_GO : TTL_NO;
		case TTL_HLM_LT: return p->hl < in[1] ? TTL_GO : TTL_NO;
		case TTL_HLM_GT: return p->hl > in[1] ? TTL_GO : TTL_NO;
		}
		return TTL_MAYBE;
	}
	if (!strcmp(e->name, "HL") && !e->rev && e->infolen >= 2 && in[0] <= 2) {
		if (in[0] == 0)
			p->hl = in[1];
		else if (p->hl < 0)
			return TTL_UNK;
		else
			p->hl = ttl_target(in[0], in[1], p->hl);
		return TTL_GO;
	}
	if (!strcmp(e->name, "MARK")) {
		/* xt_mark_tginfo2: mark = (mark & ~mask) ^ value */
		if (e->rev == 2 && e->infolen >= 8) {
			p->mknown = p->mknown || nn_u32(in + 4) == ~0U;
			p->mark = (p->mark & ~nn_u32(in + 4)) ^ nn_u32(in);
		} else {
			p->mknown = 0;
		}
		return TTL_GO;
	}
	if (!strcmp(e->name, "CONNMARK")) {
		/* xt_connmark_tginfo1/2: ctmark, ctmask, nfmask, then mode (tginfo2: after the shift) */
		unsigned int mo = e->rev >= 2 ? 14 : 12;

		if (!e->rev || e->infolen <= mo || in[mo] == TTL_CONNMARK_RESTORE)
			p->mknown = 0;
		return TTL_GO;
	}
	if (!strcmp(e->name, "HMARK")) {
		p->mknown = 0;
		return TTL_GO;
	}
	for (i = 0; i < sizeof(passive) / sizeof(passive[0]); i++)
		if (!strcmp(e->name, passive[i]))
			return TTL_GO;
	return TTL_UNK;
}

static int ttl_ev_stmt(const struct nn_expr *e)
{
	static const char *const passive[] = { "counter", "log", "last", "notrack", "flow_offload", "dup" };
	static const char *const maybe[] = { "limit", "quota", "connlimit", "dynset", "objref" };
	unsigned int i;

	for (i = 0; i < sizeof(passive) / sizeof(passive[0]); i++)
		if (!strcmp(e->name, passive[i]))
			return TTL_GO;
	for (i = 0; i < sizeof(maybe) / sizeof(maybe[0]); i++)
		if (!strcmp(e->name, maybe[i]))
			return TTL_MAYBE;
	return TTL_UNK;	/* reject, queue, fwd, tproxy, synproxy... */
}

static int ttl_ev_enter_base(struct ttl_ev *ev, struct ttl_path *p)
{
	while (p->base == ev->nbase[p->stage]) {
		if (p->stage) {
			p->done = 1;
			return TTL_END;
		}
		p->stage = 1;
		p->base = 0;
	}
	p->chain = ev->bases[p->stage][p->base];
	p->rule = p->expr = p->sp = 0;
	p->hl0 = p->hl;
	p->rekey = 0;
	p->mark0 = p->mark;
	p->mknown0 = p->mknown;
	return TTL_JUMPED;
}

/* the base chain is done (accept, policy accept) */
static int ttl_ev_next_base(struct ttl_ev *ev, struct ttl_path *p)
{
	const struct nn_chain *c = &ev->rs->chains[ev->bases[p->stage][p->base]];

	/* nf_route_table_hook6: mark, addresses, hop limit or flow label changed, routed again */
	if (!p->stage && c->type == NN_T_ROUTE) {
		if (!(p->mknown && p->mknown0 && p->mark == p->mark0) &&
		    !(p->mknown && ev->tun->route && ev->tun->route(ev->tun, p->mark)))
			return TTL_UNK;
		if (p->rekey || p->hl != p->hl0)
			p->reroute = 1;
	}
	p->base++;
	return ttl_ev_enter_base(ev, p);
}

static int ttl_ev_policy(struct ttl_ev *ev, struct ttl_path *p)
{
	if (ev->rs->chains[ev->bases[p->stage][p->base]].policy != NN_ACCEPT)
		return TTL_UNK;
	return ttl_ev_next_base(ev, p);
}

static int ttl_ev_expr(struct ttl_ev *ev, struct ttl_path *p, const struct nn_expr *e);
static int ttl_ev_quiet(struct ttl_ev *ev, const struct ttl_path *p, unsigned int chain, unsigned int depth,
			unsigned char *rekey);

static int ttl_ev_quiet_verdict(struct ttl_ev *ev, const struct ttl_path *p, int code, unsigned int target,
				unsigned int depth, unsigned char *rekey)
{
	switch (code) {
	case NN_CONTINUE:
	case NN_BREAK:
	case NN_RETURN:
		return 1;
	case NN_JUMP:
	case NN_GOTO:
		/* nf_tables refuses rule sets nested deeper than NFT_JUMP_STACK_SIZE, goto included */
		return target != NN_NONE && depth < TTL_EV_DEPTH && ttl_ev_quiet(ev, p, target, depth + 1, rekey);
	}
	return 0;
}

/*
 * Every way through the chain (and what it jumps to) returns to the caller with the hop limit, the
 * mark and the header p has, unless it drops, queues or accepts: it is passed in one step instead of
 * being followed both ways at each undecidable test (set matches, rates), which can take more than
 * TTL_EV_FORKS. rekey collects whether some way writes an address.
 */
static int ttl_ev_quiet(struct ttl_ev *ev, const struct ttl_path *p, unsigned int chain, unsigned int depth,
			unsigned char *rekey)
{
	const struct nn_ruleset *rs = ev->rs;
	const struct nn_chain *c = &rs->chains[chain];
	const struct nn_rule *r;
	const struct nn_expr *e;
	const struct nn_set *s;
	unsigned int i, j, k;

	for (i = 0; i < c->nrule; i++) {
		r = &rs->rules[c->rule + i];
		/* the rule's expressions in order, as if each matched; a verdict ends it */
		ev->tmp = *p;
		memset(ev->tmp.known, 0, sizeof(ev->tmp.known));
		for (j = 0; j < r->nexpr; j++) {
			e = &nn_rule_x(rs, r)[j];
			if (++ev->steps > TTL_EV_STEPS)
				return 0;
			if (e->kind == NN_IMMEDIATE && e->dreg == 0 && e->verdict == NN_CONTINUE)
				continue;
			if ((e->kind == NN_IMMEDIATE || e->kind == NN_LOOKUP) && e->dreg == 0)
				break;
			if (ttl_ev_expr(ev, &ev->tmp, e) == TTL_UNK || ev->tmp.hl != p->hl ||
			    ev->tmp.mknown != p->mknown || ev->tmp.mark != p->mark ||
			    memcmp(ev->tmp.hdr, p->hdr, TTL_EV_HDR) || memcmp(ev->tmp.hknown, p->hknown, TTL_EV_HDR))
				return 0;
		}
		*rekey |= ev->tmp.rekey;
		if (j == r->nexpr)
			continue;
		if (e->kind == NN_IMMEDIATE) {
			if (!ttl_ev_quiet_verdict(ev, p, e->verdict, e->chain, depth, rekey))
				return 0;
			continue;
		}
		if (e->set == NN_NONE || e->sreg == NN_NOREG)
			return 0;
		s = &rs->sets[e->set];
		if (!s->read || s->partial)
			return 0;
		for (k = 0; k < s->nelem; k++)
			if (!ttl_ev_quiet_verdict(ev, p, rs->elems[s->elem + k].verdict, rs->elems[s->elem + k].chain,
						  depth, rekey))
				return 0;
	}
	return 1;
}

static int ttl_ev_verdict(struct ttl_ev *ev, struct ttl_path *p, int code, unsigned int target)
{
	unsigned char rekey = 0;

	switch (code) {
	case NN_CONTINUE:
		p->expr++;
		return TTL_JUMPED;
	case NN_BREAK:
		ttl_ev_next_rule(p);
		return TTL_JUMPED;
	case NN_ACCEPT:
		return ttl_ev_next_base(ev, p);
	case NN_JUMP:
	case NN_GOTO:
		if (target == NN_NONE || (code == NN_JUMP && p->sp == TTL_EV_DEPTH))
			return TTL_UNK;
		if (ttl_ev_quiet(ev, p, target, p->sp + 1, &rekey)) {
			p->rekey |= rekey;
			if (code == NN_GOTO)
				return ttl_ev_verdict(ev, p, NN_RETURN, NN_NONE);
			ttl_ev_next_rule(p);
			return TTL_JUMPED;
		}
		if (code == NN_JUMP)
			p->stack[p->sp++] = (struct ttl_frame){ p->chain, p->rule + 1 };
		p->chain = target;
		p->rule = p->expr = 0;
		return TTL_JUMPED;
	case NN_RETURN:
		if (!p->sp)
			return ttl_ev_policy(ev, p);
		p->sp--;
		p->chain = p->stack[p->sp].chain;
		p->rule = p->stack[p->sp].rule;
		p->expr = 0;
		return TTL_JUMPED;
	}
	return TTL_UNK;	/* drop, queue, stolen */
}

static int ttl_ev_expr(struct ttl_ev *ev, struct ttl_path *p, const struct nn_expr *e)
{
	switch (e->kind) {
	case NN_LOAD:
		if (e->dreg == NN_NOREG || e->dreg * 4 + e->len > TTL_EV_REGB)
			return TTL_UNK;
		ttl_ev_load(ev, p, e);
		return TTL_GO;
	case NN_IMMEDIATE:
		if (e->dreg == 0)
			return ttl_ev_verdict(ev, p, e->verdict, e->chain);
		ttl_ev_store(p, e->dreg, e->data, e->len, 1);
		return TTL_GO;
	case NN_BITWISE:
		ttl_ev_bitwise(p, e);
		return TTL_GO;
	case NN_BYTEORDER:
		ttl_ev_store(p, e->dreg, e->data, e->len, 0);
		return TTL_GO;
	case NN_CMP:
	case NN_RANGE:
		return ttl_ev_cmp(p, e);
	case NN_LOOKUP:
		return ttl_ev_lookup(ev, p, e);
	case NN_SET:
		return ttl_ev_set(p, e);
	case NN_STMT:
		return ttl_ev_stmt(e);
	case NN_MATCH:
	case NN_TARGET:
		return ttl_ev_compat(p, e);
	}
	return TTL_UNK;
}

/* One way through OUTPUT then POSTROUTING: the hop limit it leaves with, or TTL_HL_UNKNOWN. */
static int ttl_ev_path(struct ttl_ev *ev, struct ttl_path *p)
{
	const struct nn_ruleset *rs = ev->rs;
	const struct nn_chain *c;
	const struct nn_rule *r;
	struct ttl_path q;
	int v;

	for (;;) {
		if (++ev->steps > TTL_EV_STEPS)
			return TTL_HL_UNKNOWN;
		c = &rs->chains[p->chain];
		if (p->rule == c->nrule) {
			if (!p->sp)
				v = ttl_ev_policy(ev, p);
			else
				v = ttl_ev_verdict(ev, p, NN_RETURN, NN_NONE);
		} else {
			r = &rs->rules[c->rule + p->rule];
			if (!p->expr)
				memset(p->known, 0, sizeof(p->known));
			if (p->expr == r->nexpr) {
				ttl_ev_next_rule(p);
				continue;
			}
			v = ttl_ev_expr(ev, p, &nn_rule_x(rs, r)[p->expr]);
			if (v == TTL_MAYBE) {
				q = *p;
				ttl_ev_next_rule(&q);
				if (!ttl_ev_fork(ev, &q))
					return TTL_HL_UNKNOWN;
				v = TTL_GO;
			}
			if (v == TTL_GO)
				p->expr++;
			else if (v == TTL_NO)
				ttl_ev_next_rule(p);
		}
		if (v == TTL_UNK)
			return TTL_HL_UNKNOWN;
		if (v == TTL_END)
			return p->hl;
	}
}

/*
 * The mark bits ttl_outer_eval can depend on, routing aside (the caller adds the fwmark rules'
 * masks): those an ip6/inet rule reads (narrowed by the AND that follows the load) or a MARK
 * target writes (a write changes the mark, and so routes again, depending on them). A native mark
 * set counts as all bits. Marks equal under the result give the same answer.
 */
static unsigned int ttl_mark_bits(const struct nn_ruleset *rs)
{
	const struct nn_expr *x, *e;
	const struct nn_rule *r;
	unsigned int i, j, m = 0;

	if (!rs)
		return ~0U;
	for (i = 0; i < rs->nrule; i++) {
		r = &rs->rules[i];
		if (rs->chains[r->chain].family != NN_IPV6 && rs->chains[r->chain].family != NN_INET)
			continue;
		x = nn_rule_x(rs, r);
		for (j = 0; j < r->nexpr; j++) {
			e = &x[j];
			if (e->kind == NN_LOAD && !strcmp(e->name, "meta") && e->key == NN_META_MARK) {
				if (j + 1 < r->nexpr && x[j + 1].kind == NN_BITWISE && x[j + 1].op == NN_BITWISE_BOOL &&
				    x[j + 1].sreg == e->dreg && x[j + 1].dreg == e->dreg && x[j + 1].len == 4)
					m |= nn_u32(x[j + 1].data);
				else
					m = ~0U;
			} else if (e->kind == NN_SET && !strcmp(e->name, "meta") && e->key == NN_META_MARK) {
				m = ~0U;
			} else if (e->kind == NN_TARGET && !strcmp(e->name, "MARK")) {
				m |= e->rev == 2 && e->infolen >= 8 ? nn_u32((const unsigned char *)e->info + 4) : ~0U;
			}
		}
	}
	return m;
}

/* rs NULL: the rule set could not be read */
static int ttl_outer_eval(struct ttl_ev *ev, const struct nn_ruleset *rs, const struct ttl_tun *tun)
{
	static const unsigned char hooks[2] = { NN_LOCAL_OUT, NN_POST_ROUTING };
	unsigned int b[TTL_EV_BASES], i, j, n;
	struct ttl_path p;
	int first = TTL_HL_UNKNOWN, hl, ways = 0;

	if (!rs || rs->legacy & NN_FAM_IPV6)
		return TTL_HL_UNKNOWN;
	for (i = 0; i < rs->nchain; i++)
		if (rs->chains[i].base && rs->chains[i].family == NN_NETDEV && rs->chains[i].hook == NN_EGRESS &&
		    rs->chains[i].nrule)
			return TTL_HL_UNKNOWN;	/* runs on the underlay device after POSTROUTING */
	ev->rs = rs;
	ev->tun = tun;
	ev->steps = ev->nforks = 0;
	for (i = 0; i < 2; i++) {
		n = nn_base_chains(rs, NN_IPV6, hooks[i], b, TTL_EV_BASES);
		if (n == NN_NONE)
			return TTL_HL_UNKNOWN;
		ev->nbase[i] = 0;
		for (j = 0; j < n; j++)
			if (rs->chains[b[j]].type != NN_T_NAT)
				ev->bases[i][ev->nbase[i]++] = b[j];
	}
	memset(&p, 0, sizeof(p));
	p.hl = tun->hops;
	p.mark = tun->mark;
	p.mknown = 1;
	p.hdr[6] = 4;
	memcpy(&p.hdr[8], tun->saddr, 16);
	memcpy(&p.hdr[24], tun->daddr, 16);
	memset(&p.hknown[6], 1, 34);
	ttl_ev_enter_base(ev, &p);
	for (;;) {
		hl = p.done ? p.hl : ttl_ev_path(ev, &p);
		if (hl == TTL_HL_UNKNOWN || (ways++ && hl != first))
			return TTL_HL_UNKNOWN;
		first = hl;
		if (!ev->nforks)
			return first;
		p = ev->forks[--ev->nforks];
	}
}

#endif

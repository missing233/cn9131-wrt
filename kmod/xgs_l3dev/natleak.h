/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Reporting of connections that an IPsec policy matched before source NAT and that left
 * unencrypted (xgs_l3dev_ipsec.h).
 *
 * A policy (xfrm index, never 0) gets one full report on its first leak; later leaks are
 * counted and summarised at most once per period, and only when there were any. A full
 * table takes the slot of a policy quiet for a whole period; without one the leak is
 * counted under "other policies". Times are caller ticks, compared wrap-safe.
 */
#ifndef XGS_NATLEAK_H
#define XGS_NATLEAK_H

#define NATLEAK_SLOTS 32
#define NATLEAK_DESC 112

enum { NATLEAK_COUNTED, NATLEAK_REPORT };

/* The exemption the report asks for, worded as the WebUI alert: fw4
 * puts a zone's NAT rules before its masquerading, so an ACCEPT for the remote subnet keeps the
 * packet's source address for the policy. */
#define NATLEAK_HINT "Add a NAT rule with action ACCEPT for the remote IPsec subnet under Firewall - NAT Rules, " \
	"or add this section to /etc/config/firewall, then reload the firewall: config nat; " \
	"option name 'IPsec-exempt'; option src 'wan'; option dest_ip '<remote subnet>'; option proto 'all'; " \
	"option target 'ACCEPT'"

struct natleak_ent {
	unsigned int index;		/* 0 = free */
	unsigned long last_leak, last_report, pending;
	char desc[NATLEAK_DESC];	/* the policy selector, for summaries */
};

struct natleak_tab {
	struct natleak_ent ent[NATLEAK_SLOTS];
	struct natleak_ent other;
	unsigned long total;
};

/* First packet of a new connection, from the first POST_ROUTING hook to the last one
 * before conntrack confirm, on one CPU (no hook between them sleeps). */
struct natleak_carry {
	const void *skb;		/* set: its route carried an IPsec bundle before NAT */
	unsigned int index;		/* that bundle's policy */
};

/* Before any NAT. bundle_index: policy of the IPsec bundle on the route, 0 = none. */
static inline void natleak_pre(struct natleak_carry *c, const void *skb, unsigned int bundle_index)
{
	c->skb = bundle_index ? skb : 0;
	c->index = bundle_index;
}

/* After all NAT: the policy whose protection source NAT removed from this first packet, or 0.
 * first = 0: the carry is stale (its packet was dropped before this hook; skb memory reused). */
static inline unsigned int natleak_post(struct natleak_carry *c, const void *skb, int first, int src_nat,
					int bundle_after)
{
	if (c->skb != skb)
		return 0;
	c->skb = 0;
	return first && src_nat && !bundle_after ? c->index : 0;
}

typedef void (*natleak_emit_fn)(const struct natleak_ent *e, unsigned long n, void *ctx);

static inline int natleak_due(unsigned long now, unsigned long since, unsigned long period)
{
	return (long)(now - since) >= (long)period;
}

/* A first packet of policy index left unencrypted. NATLEAK_REPORT: *out is a new
 * slot, the caller fills desc and logs in full; otherwise the leak was counted. */
static inline int natleak_note(struct natleak_tab *t, unsigned int index, unsigned long now,
			       unsigned long period, struct natleak_ent **out)
{
	struct natleak_ent *e, *free_e = 0, *quiet = 0;

	t->total++;
	for (e = t->ent; e < t->ent + NATLEAK_SLOTS; e++) {
		if (e->index == index) {
			e->pending++;
			e->last_leak = now;
			*out = e;
			return NATLEAK_COUNTED;
		}
		if (!e->index) {
			if (!free_e)
				free_e = e;
		} else if (!e->pending && natleak_due(now, e->last_leak, period) &&
			   (!quiet || (long)(e->last_leak - quiet->last_leak) < 0)) {
			quiet = e;
		}
	}
	e = free_e ? free_e : quiet;
	if (!e) {
		t->other.pending++;
		t->other.last_leak = now;
		*out = &t->other;
		return NATLEAK_COUNTED;
	}
	e->index = index;
	e->pending = 0;
	e->last_leak = e->last_report = now;
	e->desc[0] = 0;
	*out = e;
	return NATLEAK_REPORT;
}

static inline void natleak_flush_one(struct natleak_ent *e, unsigned long now, natleak_emit_fn emit, void *ctx)
{
	if (e->pending)
		emit(e, e->pending, ctx);
	e->pending = 0;
	e->last_report = now;
}

/* Summaries whose period has passed. Returns whether leaks are still waiting for one. */
static inline int natleak_sweep(struct natleak_tab *t, unsigned long now, unsigned long period,
				natleak_emit_fn emit, void *ctx)
{
	struct natleak_ent *e;
	int waiting = 0;

	for (e = t->ent; e <= &t->other; e++) {
		if (!e->pending)
			continue;
		if (natleak_due(now, e->last_report, period))
			natleak_flush_one(e, now, emit, ctx);
		else
			waiting = 1;
	}
	return waiting;
}

/* The policy was deleted (index 0: all policies flushed): summarise what is pending, free the slot. */
static inline void natleak_forget(struct natleak_tab *t, unsigned int index, unsigned long now,
				  natleak_emit_fn emit, void *ctx)
{
	struct natleak_ent *e;

	for (e = t->ent; e < t->ent + NATLEAK_SLOTS; e++)
		if (e->index && (!index || e->index == index)) {
			natleak_flush_one(e, now, emit, ctx);
			e->index = 0;
		}
	if (!index)
		natleak_flush_one(&t->other, now, emit, ctx);
}

#endif

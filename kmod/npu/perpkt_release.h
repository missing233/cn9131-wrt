/* SPDX-License-Identifier: GPL-2.0 */
/*
 * perpkt release for NFQUEUE probe sites: a connection pinned by the queue goes back to the NPU
 * once every direction that reached the NFQUEUE target has since had a packet leave the host
 * without reaching it. That is the inline DPI's own cut-through: its verdict mark, saved to the
 * connmark, makes the rules skip the queue (Suricata nfq.bypass-mark). A connection the DPI
 * keeps receiving, or drops, never leaves uninspected and stays on the host.
 * Every other probe site keeps the pp_leave rule of perpkt_table.h.
 */
#ifndef NPU_PERPKT_RELEASE_H
#define NPU_PERPKT_RELEASE_H

/*
 * The packet that reached the NFQUEUE target on this CPU. Without a listener --queue-bypass
 * lets it continue in the same softirq, so it is still the same packet at the last POSTROUTING
 * hook. A queued packet comes back in the listener's context, where a softirq can run in
 * between: the verdict path counts it on the connection instead (pp_rel_reinject).
 * Every PREROUTING pass starts empty.
 */
struct pp_touch {
	unsigned long skb;
};

static inline void pp_touch_begin(struct pp_touch *t)
{
	t->skb = 0;
}

static inline void pp_touch_queue(struct pp_touch *t, unsigned long skb)
{
	t->skb = skb;
}

/* at the last POSTROUTING hook */
static inline int pp_touch_take(struct pp_touch *t, unsigned long skb)
{
	int touched = t->skb == skb;

	t->skb = 0;
	return touched;
}

/*
 * Per direction: hit = gen of the last packet that reached the NFQUEUE target (0 none), clean =
 * gen of the last packet that left without reaching it after that, back = packets returned by
 * the queue that have not left yet. A direction is settled when it never hit or left clean
 * under the current gen; a rule set change (new gen) asks for a new clean pass.
 * A returned packet that is dropped before it leaves stays in back; the next uninspected packet
 * takes its place, which only delays the release by one packet.
 */
struct pp_rel {
	unsigned int hit[2];
	unsigned int clean[2];
	unsigned int back[2];
};

static inline void pp_rel_hit(struct pp_rel *r, unsigned int dir, unsigned int gen)
{
	r->hit[dir] = gen;
	r->clean[dir] = 0;
}

/* nf_reinject with ACCEPT, REPEAT or STOP: the listener, or a full fail-open queue, returned
 * the packet */
static inline void pp_rel_reinject(struct pp_rel *r, unsigned int dir)
{
	r->back[dir]++;
}

/* a packet leaves the host in direction dir; 1 = the queue no longer holds the connection */
static inline int pp_rel_leave(struct pp_rel *r, unsigned int dir, unsigned int gen, int touched)
{
	unsigned int d;

	if (r->back[dir])
		r->back[dir]--;
	else if (!touched)
		r->clean[dir] = gen;
	for (d = 0; d < 2; d++)
		if (r->hit[d] && r->clean[d] != gen)
			return 0;
	return 1;
}

#endif

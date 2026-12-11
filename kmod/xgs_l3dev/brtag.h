/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The tag MACs of the NPU contexts on the host side (l3dev).
 *
 * A tag is this router's address toward the NPU. The NPU encapsulates into a context's session or
 * tunnel whatever a port sends toward its tag, and only its decapsulation writes the tag as a
 * source; on a port where it has a context (with callbacks) it drops every wire frame carrying a
 * tag as source. npud registers the tags (before the contexts exist, until after they are gone)
 * and, once programmed, the front ports each one covers: the set below.
 *  - A frame from a tag is accepted on a front port only where that tag is covered, through a bond
 *    of front ports (its slaves were checked), and nowhere else; so the l3dev never claims, and no
 *    bridge learns the tag from, a frame the NPU did not decapsulate.
 *  - A bridge drops frames toward a tag (received or sent by the host) and frames from a tag it
 *    does not deliver to the binding's underlay.
 */
#ifndef XGS_BRTAG_H
#define XGS_BRTAG_H

#define BRTAG_MAX 128

/* one tag and one front port it covers; ifindex 0: registered, covering none */
struct brtag_ent { unsigned long long mac; int ifindex; };
struct brtag_set { unsigned int n; struct brtag_ent e[BRTAG_MAX]; };

static inline int brtag_less(const struct brtag_ent *a, const struct brtag_ent *b)
{
	return a->mac < b->mac || (a->mac == b->mac && a->ifindex < b->ifindex);
}

static inline void brtag_sort(struct brtag_set *s)
{
	unsigned int i, j;

	for (i = 1; i < s->n; i++) {
		struct brtag_ent v = s->e[i];

		for (j = i; j > 0 && brtag_less(&v, &s->e[j - 1]); j--)
			s->e[j] = s->e[j - 1];
		s->e[j] = v;
	}
}

/* the first entry of mac in a sorted set, or -1 */
static inline int brtag_find(const struct brtag_set *s, unsigned long long mac)
{
	unsigned int lo = 0, hi = s->n;

	while (lo < hi) {
		unsigned int mid = (lo + hi) / 2;

		if (s->e[mid].mac < mac)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < s->n && s->e[lo].mac == mac ? (int)lo : -1;
}

static inline int brtag_covers(const struct brtag_set *s, unsigned long long mac, int ifindex)
{
	int i = brtag_find(s, mac);

	for (; i >= 0 && (unsigned int)i < s->n && s->e[i].mac == mac; i++)
		if (ifindex && s->e[i].ifindex == ifindex)
			return 1;
	return 0;
}

/* where a frame was received, with any VLAN device stripped */
enum brtag_port { BRTAG_FRONT, BRTAG_FRONT_BOND, BRTAG_OTHER };

/* receive hook of front ports and bridge ports: 1 accept, 0 drop */
static inline int brtag_src_ok(int from_tag, enum brtag_port kind, int covered)
{
	if (!from_tag)
		return 1;
	if (kind == BRTAG_FRONT)
		return covered;
	return kind == BRTAG_FRONT_BOND;
}

enum brtag_verdict { BRTAG_BRIDGE, BRTAG_CLAIM, BRTAG_DROP };

/* bridge ingress; claimable: the source tag's binding has a bridge underlay that this frame, of a
 * family it carries and addressed to the underlay, is delivered to */
static inline enum brtag_verdict brtag_verdict(int to_tag, int from_tag, int claimable)
{
	if (to_tag)
		return BRTAG_DROP;
	if (!from_tag)
		return BRTAG_BRIDGE;
	return claimable ? BRTAG_CLAIM : BRTAG_DROP;
}

#endif

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Port order of one new connection.
 * Probe i of connection n looks at range r = (n + i) % count, at offset
 * (h(n, r) + i / count) % length of that range: consecutive probes move to the
 * next range, a full round over the ranges moves one port on. The start offset
 * is hashed per connection and range, so a bounded number of probes samples
 * the set rather than a few columns that earlier connections filled first.
 * Within a range the offsets are consecutive, so count * length probes visit
 * every port of a set of equal ranges (every MAP port set) once.
 */
#ifndef _PORTSET_SCAN_H
#define _PORTSET_SCAN_H

#include <linux/types.h>

/* host byte order, min <= max */
struct portset_range {
	__u16 min;
	__u16 max;
};

struct portset_ranges {
	unsigned int count;
	unsigned int total;		/* ports */
	struct portset_range range[];
};

#define PORTSET_MAP_LEN		(65536 / 8)

/* COUNT ranges [first + i * step, last + i * step] (nft_portset.h) */
struct portset_group {
	__u16 first;
	__u16 last;
	__u16 step;
	__u16 count;
};

static inline bool portset_bit(const __u8 *ports, unsigned int p)
{
	return ports[p >> 3] & (1 << (p & 7));
}

/* a step of at least the range length keeps the ranges of a group apart: filling one sets at most 65536 bits */
static inline bool portset_group_ok(const struct portset_group *g)
{
	return g->count && g->first <= g->last && (g->count == 1 || g->step > g->last - g->first) &&
	       g->last + (__u32)(g->count - 1) * g->step <= 65535;
}

/* adds the ports of a valid group to the bitmap */
static inline void portset_group_bitmap(const struct portset_group *g, __u8 *ports)
{
	unsigned int i, p;

	for (i = 0; i < g->count; i++)
		for (p = g->first + i * g->step; p <= g->last + i * g->step; p++)
			ports[p >> 3] |= 1 << (p & 7);
}

/* ranges of the bitmap in port order; returns their number, fills @r when not NULL */
static inline unsigned int portset_bitmap_ranges(const __u8 *ports, struct portset_range *r)
{
	unsigned int p, n = 0;

	for (p = 0; p < 65536; p++) {
		if (!portset_bit(ports, p))
			continue;
		if (p && portset_bit(ports, p - 1)) {
			if (r)
				r[n - 1].max = p;
			continue;
		}
		if (r)
			r[n].min = r[n].max = p;
		n++;
	}
	return n;
}

/*
 * The groups of @s: in port order, each range joins the group before it when it has
 * the same length and the same distance to its predecessor. Returns their number,
 * fills @g when not NULL. nftables linearizes a port set the same way.
 */
static inline unsigned int portset_groups(const struct portset_ranges *s, struct portset_group *g)
{
	struct portset_group c = { 0 };
	const struct portset_range *r;
	unsigned int i, n = 0;

	for (i = 0; i < s->count; i++) {
		r = &s->range[i];
		if (c.count && r->max - r->min == c.last - c.first &&
		    (c.count == 1 || r->min == c.first + c.count * c.step)) {
			if (c.count++ == 1)
				c.step = r->min - c.first;
			continue;
		}
		if (c.count && g)
			g[n - 1] = c;
		c = (struct portset_group){ .first = r->min, .last = r->max, .count = 1 };
		n++;
	}
	if (g)
		g[n - 1] = c;
	return n;
}

/* whether @port is in @s (ranges sorted, disjoint) */
static inline bool portset_in(const struct portset_ranges *s, unsigned int port)
{
	unsigned int lo = 0, hi = s->count, m;

	while (lo < hi) {
		m = (lo + hi) / 2;
		if (port < s->range[m].min)
			hi = m;
		else if (port > s->range[m].max)
			lo = m + 1;
		else
			return true;
	}
	return false;
}

/* first port @ok accepts within @tries probes, or -1 */
static inline int portset_scan(const struct portset_ranges *s, unsigned int n, unsigned int tries,
			       bool (*ok)(unsigned int port, void *arg), void *arg)
{
	unsigned int start = n % s->count, i, k, off, port;
	const struct portset_range *r;

	if (tries > s->total)
		tries = s->total;
	for (i = 0; i < tries; i++) {
		k = (start + i) % s->count;
		r = &s->range[k];
		off = ((n * 0x9e3779b1u) ^ (k * 0x85ebca6bu)) >> 16;
		port = r->min + (off + i / s->count) % (r->max - r->min + 1u);
		if (ok(port, arg))
			return port;
	}
	return -1;
}

/*
 * The port of a new connection, in nf_nat_core get_unique_tuple's order for a port
 * range: its own source port @own when that is in the set and @ok (a connection
 * from the mapped address itself, @local, before anything else); the port @hint
 * the same internal endpoint had last (-1: none); else the first the scan finds.
 */
static inline int portset_pick(const struct portset_ranges *s, unsigned int own, bool local, int hint,
			       unsigned int n, unsigned int tries,
			       bool (*ok)(unsigned int port, void *arg), void *arg)
{
	bool keep = portset_in(s, own);

	if (keep && local && ok(own, arg))
		return own;
	if (hint >= 0 && portset_in(s, hint) && ok(hint, arg))
		return hint;
	if (keep && !local && ok(own, arg))
		return own;
	return portset_scan(s, n, tries, ok, arg);
}

#endif

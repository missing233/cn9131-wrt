/* SPDX-License-Identifier: GPL-2.0 */
/* hwdom guards: address prefixes whose frames the switch chip traps to the CPU instead of
 * forwarding (switchd TCAM guards). Such a frame has not been forwarded by the chip, so it must
 * not carry offload_fwd_mark. The includer provides
 * HWG_PTON4/HWG_PTON6 (text -> bytes, non-zero on success).
 *
 * List text, one guard per line: <bridge> <4|6><s|d> <address>/<prefix length> */
#ifndef XGS_HWDOM_GUARD_H
#define XGS_HWDOM_GUARD_H

#define HWG_MAX 256
#define HWG_NAME 16

struct hwdom_guard {
	char br[HWG_NAME];
	unsigned char v6, dst, plen;
	unsigned char addr[16];
};

static inline int hwg_prefix_eq(const unsigned char *a, const unsigned char *b, int plen)
{
	int full = plen / 8, rest = plen % 8;

	if (memcmp(a, b, full))
		return 0;
	return !rest || !((a[full] ^ b[full]) & (0xff00 >> rest));
}

/* one line (NUL terminated, no newline) -> g; 0 or -EINVAL */
static inline int hwg_parse_line(char *line, struct hwdom_guard *g)
{
	char *fam = strchr(line, ' '), *addr, *slash, *end;
	unsigned long plen;
	int alen, i;

	if (!fam || fam == line || fam - line >= HWG_NAME)
		return -EINVAL;
	memset(g, 0, sizeof(*g));
	memcpy(g->br, line, fam - line);
	fam++;
	if ((fam[0] != '4' && fam[0] != '6') || (fam[1] != 's' && fam[1] != 'd') || fam[2] != ' ')
		return -EINVAL;
	g->v6 = fam[0] == '6';
	g->dst = fam[1] == 'd';
	addr = fam + 3;
	slash = strchr(addr, '/');
	if (!slash || !slash[1])
		return -EINVAL;
	*slash = 0;
	alen = g->v6 ? 16 : 4;
	if (!(g->v6 ? HWG_PTON6(addr, g->addr) : HWG_PTON4(addr, g->addr)))
		return -EINVAL;
	plen = simple_strtoul(slash + 1, &end, 10);
	if (*end || plen > (unsigned long)alen * 8)
		return -EINVAL;
	g->plen = plen;
	/* bits past the prefix must be clear: the list is compared as written */
	for (i = 0; i < alen * 8; i++)
		if (i >= g->plen && (g->addr[i / 8] & (0x80 >> (i % 8))))
			return -EINVAL;
	return 0;
}

/* text (modified in place) -> g[0..HWG_MAX); the number of guards or -EINVAL */
static inline int hwg_parse(char *text, struct hwdom_guard *g)
{
	int n = 0;
	char *line;

	while ((line = strsep(&text, "\n")) != NULL) {
		if (!*line)
			continue;
		if (n == HWG_MAX || hwg_parse_line(line, &g[n]))
			return -EINVAL;
		n++;
	}
	return n;
}

/* l3 = the IP header of an untagged frame (after the port's own VLAN, if any), len = bytes
 * readable there. The chip looks at the address bytes only, so nothing else is checked. */
static inline int hwg_match(const struct hwdom_guard *g, int n, const char *br, int v6,
			    const unsigned char *l3, int len)
{
	int i;

	if (len < (v6 ? 40 : 20))
		return 0;
	for (i = 0; i < n; i++) {
		const unsigned char *a;

		if (g[i].v6 != v6 || strcmp(g[i].br, br))
			continue;
		a = l3 + (v6 ? (g[i].dst ? 24 : 8) : (g[i].dst ? 16 : 12));
		if (hwg_prefix_eq(a, g[i].addr, g[i].plen))
			return 1;
	}
	return 0;
}
#endif

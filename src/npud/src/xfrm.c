/*
 * xfrm.c — IPsec policies as the steering control plane sees them: NETLINK_XFRM policy
 * messages → list of {dir, family, dst, dplen, src, splen, peer, mode}. Pure over bytes;
 * the socket side is xfrm_nl.c.
 */
#include "npud.h"
#include "xfrm_abi.h"
#include <string.h>

_Static_assert(sizeof(struct xfrm_policy_info) == 168, "xfrm_userpolicy_info layout");
_Static_assert(sizeof(struct xfrm_tmpl) == 64, "xfrm_user_tmpl layout");

static lt *ip4(uint32_t be)
{
	const unsigned char *b = (const unsigned char *)&be;
	return lt_strf("%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* Append one table per XFRM_MSG_NEWPOLICY in buf (a dump or an event batch); other
 * message types are skipped. Returns the number appended. */
int xfrm_parse_policies(const void *buf, size_t len, lt *out)
{
	const unsigned char *p = buf;
	int n = 0;
	while (len >= sizeof(struct xfrm_nlhdr)) {
		struct xfrm_nlhdr h; memcpy(&h, p, sizeof h);
		size_t ml = h.len;
		if (ml < sizeof h || ml > len) break;
		size_t body = sizeof(struct xfrm_nlhdr) + sizeof(struct xfrm_policy_info);
		if (h.type == XFRM_MSG_NEWPOLICY && ml >= body) {
			struct xfrm_policy_info pi; memcpy(&pi, p + sizeof h, sizeof pi);
			lt *t = lt_tab();
			lt_setn(t, "dir", pi.dir); lt_setn(t, "action", pi.action); lt_setn(t, "family", pi.sel.family);
			lt_setn(t, "dplen", pi.sel.prefixlen_d); lt_setn(t, "splen", pi.sel.prefixlen_s);
			if (pi.sel.family == 2) { lt_set(t, "dst", ip4(pi.sel.daddr.a4)); lt_set(t, "src", ip4(pi.sel.saddr.a4)); }
			/* first template: the SA this policy maps to; its daddr is the tunnel peer */
			size_t at = body;
			while (at + sizeof(struct xfrm_attr) <= ml) {
				struct xfrm_attr a; memcpy(&a, p + at, sizeof a);
				if (a.len < sizeof a || at + a.len > ml) break;
				if (a.type == XFRMA_TMPL && a.len >= sizeof a + sizeof(struct xfrm_tmpl)) {
					struct xfrm_tmpl tm; memcpy(&tm, p + at + 4, sizeof tm);
					lt_setn(t, "mode", tm.mode); lt_setn(t, "peer_family", tm.family); lt_setn(t, "proto", tm.proto);
					if (tm.family == 2) lt_set(t, "peer", ip4(tm.daddr.a4));
					break;
				}
				at += (a.len + 3u) & ~3u;
			}
			lt_push(out, t);
			n++;
		}
		ml = (ml + 3) & ~(size_t)3;
		if (ml > len) break;
		p += ml; len -= ml;
	}
	return n;
}

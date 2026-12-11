/* SPDX-License-Identifier: GPL-2.0 */
/*
 * MAP-E port set of a CE (RFC 7597 5.1): with PSID offset a and length k, port p is
 * the CE's when bits a..a+k-1 equal the PSID and, for a > 0, the top a bits are not
 * all zero (the system ports are excluded). len 0 = the whole address, no constraint.
 */
#ifndef XGS_PSID_H
#define XGS_PSID_H

struct xgs_psid {
	unsigned char off, len;
	unsigned short psid;
};

static inline int xgs_psid_valid(unsigned off, unsigned len, unsigned psid)
{
	return len <= 16 && off + len <= 16 && (len == 0 || psid < (1u << len));
}

static inline int xgs_psid_port_ok(const struct xgs_psid *s, unsigned port)
{
	if (!s->len)
		return 1;
	if (s->off && !(port >> (16 - s->off)))
		return 0;
	return ((port >> (16 - s->off - s->len)) & ((1u << s->len) - 1)) == s->psid;
}

#endif

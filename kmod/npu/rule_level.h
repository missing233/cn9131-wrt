/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What one expression of an nn_ruleset rule depends on (connection or packet), and the TTL, hop
 * limit and DSCP rewrites the NPU can repeat. One definition for perpkt, ttlkeep and dscpkeep:
 * a rewrite dscpkeep or ttlkeep learns is one perpkt leaves to them (npu_perpkt_offloadable with
 * nn_rw_names), and a condition they take as stable is one perpkt does not pin.
 */
#ifndef NPU_RULE_LEVEL_H
#define NPU_RULE_LEVEL_H

#include "npu_nft.h"
#include "rule_scope.h"

/* ---- rewrites, named as the xt targets that make them ---- */

enum { NN_RW_NONE, NN_RW_TTL, NN_RW_HL, NN_RW_DSCP, NN_RW_TOS };
static const char *const nn_rw_names[] = { NULL, "TTL", "HL", "DSCP", "TOS" };

struct nn_rw {
	unsigned char kind;
	unsigned char mode;	/* TTL/HL as xt_HL: 0 set, 1 increment, 2 decrement */
	unsigned char value;
};

#define NN_CSUM_INET	1	/* NFT_PAYLOAD_CSUM_INET */
#define NN_IP_DSCP	0xfc	/* IPv4 byte 1 */
#define NN_IP6_DSCP0	0x0f	/* IPv6 bytes 0-1: traffic class bits 7-2 */
#define NN_IP6_DSCP1	0xc0

/* bits of IPv4/IPv6 header byte off that hold the DSCP; the TTL/hop limit byte */
static inline unsigned char nn_dscp_bits(unsigned char nfproto, unsigned int off)
{
	if (nfproto == NN_IPV4)
		return off == 1 ? NN_IP_DSCP : 0;
	return off == 0 ? NN_IP6_DSCP0 : off == 1 ? NN_IP6_DSCP1 : 0;
}

static inline unsigned int nn_ttl_off(unsigned char nfproto)
{
	return nfproto == NN_IPV4 ? 8 : 7;
}

/*
 * A payload write of the network header: the bits it replaces by a constant and that constant.
 * nft writes whole bytes; a field narrower than its bytes is read, masked and xored first (ip
 * dscp set: bytes 0-1 of both families), a whole byte comes from an immediate (ip6 hoplimit set)
 * or the same read-modify-write (ip ttl set: bytes 8-9). 0: the value depends on the packet.
 */
static inline int nn_write_const(const struct nn_rule *r, const struct nn_expr *x, const struct nn_expr *e,
				 unsigned char *written, unsigned char *value)
{
	const struct nn_expr *s = nn_src(r, x, e);
	unsigned int k;

	if (!s || e->xform || e->len > NN_DATA)
		return 0;
	if (s->kind == NN_IMMEDIATE && s->dreg != 0) {
		for (k = 0; k < e->len; k++) {
			written[k] = 0xff;
			value[k] = (s->data[k] & e->mask[k]) ^ e->xor[k];
		}
		return 1;
	}
	if (!nn_is_payload(s, e->base, e->offset, e->len))
		return 0;
	for (k = 0; k < e->len; k++) {
		if (e->xor[k] & e->mask[k])
			return 0;	/* flips kept bits */
		written[k] = ~e->mask[k];
		value[k] = e->xor[k];
	}
	return 1;
}

/* expression i of r rewrites TTL, hop limit or DSCP (only those bits) as an xt target would */
static inline int nn_rewrite(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int i, struct nn_rw *w)
{
	const struct nn_expr *x = nn_rule_x(rs, r), *e = &x[i];
	unsigned char written[NN_DATA], value[NN_DATA], dscp = 0, other = 0, ttl = 0, v = 0;
	unsigned int k, off;

	memset(w, 0, sizeof(*w));
	if (e->kind == NN_TARGET) {
		if (!strcmp(e->name, "DSCP"))
			w->kind = NN_RW_DSCP;
		else if (!strcmp(e->name, "TOS"))
			w->kind = NN_RW_TOS;
		else if ((!strcmp(e->name, "TTL") || !strcmp(e->name, "HL")) && !e->rev && e->infolen >= 2 &&
			 ((const unsigned char *)e->info)[0] <= 2)
			*w = (struct nn_rw){ e->name[0] == 'T' ? NN_RW_TTL : NN_RW_HL,
				((const unsigned char *)e->info)[0], ((const unsigned char *)e->info)[1] };
		return w->kind;
	}
	if (e->kind != NN_SET || strcmp(e->name, "payload") || e->base != NN_PL_NETWORK ||
	    (r->nfproto != NN_IPV4 && r->nfproto != NN_IPV6) ||
	    (r->nfproto == NN_IPV4 && e->flags != NN_CSUM_INET) || !nn_write_const(r, x, e, written, value))
		return NN_RW_NONE;
	for (k = 0; k < e->len; k++) {
		off = e->offset + k;
		if (off == nn_ttl_off(r->nfproto)) {
			ttl = written[k];
			v = value[k];
			continue;
		}
		dscp |= written[k] & nn_dscp_bits(r->nfproto, off);
		other |= written[k] & ~nn_dscp_bits(r->nfproto, off);
	}
	if (other || (ttl && (ttl != 0xff || dscp)))
		return NN_RW_NONE;
	if (ttl)
		*w = (struct nn_rw){ r->nfproto == NN_IPV4 ? NN_RW_TTL : NN_RW_HL, 0, v };
	else if (dscp)
		w->kind = NN_RW_DSCP;
	return w->kind;
}

/* ---- connection level ---- */

/*
 * What expression i of a rule is to the packets of a connection. CONN: the same for every packet,
 * the NPU repeats what the first packets decided; PKT: may differ, or not understood; RW: a
 * rewrite nn_rewrite names, which the NPU repeats once ttlkeep or dscpkeep learn it; RAND: a
 * random choice; COUNT: a counter, it changes no outcome.
 */
enum { NN_LV_CONN, NN_LV_PKT, NN_LV_RW, NN_LV_RAND, NN_LV_COUNT };

static const char *const nn_conn_matches[] = {
	"tcp", "udp", "icmp", "icmp6", "multiport", "iprange", "comment", "mac", "set", "addrtype",
	"physdev", "devgroup", "policy", "helper", "conntrack", "state",
};
static const char *const nn_mark_matches[] = { "mark", "connmark" };
/* TCPMSS refuses a rule without a SYN match */
static const char *const nn_conn_targets[] = {
	"REJECT", "MARK", "CONNMARK", "CT", "NOTRACK", "TCPMSS",
	"SNAT", "DNAT", "MASQUERADE", "REDIRECT", "NETMAP", "FULLCONENAT",
};
static const char *const nn_conn_stmts[] = {
	"reject", "nat", "masq", "redir", "fullcone", "portset", "notrack", "flow_offload",
};

/* detail: tcp flags/options or conntrack --ctexpire, per segment;
 * tc_mark: a tc action or classifier, or a netdev chain, can set skb mark on any packet */
static inline int nn_xt_match_conn(const char *name, int detail, int tc_mark)
{
	if (nn_name_in(name, nn_mark_matches, NN_N(nn_mark_matches)))
		return !tc_mark;
	return !detail && nn_name_in(name, nn_conn_matches, NN_N(nn_conn_matches));
}

/* detail: per packet for this target's options (nn_xt_target_detail) */
static inline int nn_xt_target_conn(const char *name, int detail)
{
	return !detail && nn_name_in(name, nn_conn_targets, NN_N(nn_conn_targets));
}

/* compat details: tcp flags/options, conntrack --ctexpire (uapi layouts) */
static inline int nn_xt_match_detail(const struct nn_expr *e)
{
	const unsigned char *i = e->info;
	unsigned short f;

	if (!strcmp(e->name, "tcp"))	/* xt_tcp: option 8, flg_mask 9, invflags 11 */
		return e->infolen < 12 || i[8] || i[9] || (i[11] & 0x0c);
	if (!strcmp(e->name, "conntrack")) {	/* match_flags at 146, XT_CONNTRACK_EXPIRES */
		if (e->rev < 1 || e->rev > 3 || e->infolen < 148)
			return 1;
		memcpy(&f, i + 146, 2);
		return !!(f & 0x80);
	}
	return 0;
}

/*
 * CT taking the zone from the mark (--zone-orig/--zone-reply mark) while tc can set it: the
 * flags lead every revision, XT_CT_ZONE_MARK. CONNMARK --set-dscpmark copies each packet's DSCP
 * into the connmark: tginfo3 mode XT_CONNMARK_SET at 14, func XT_CONNMARK_DSCP at 15.
 */
static inline int nn_xt_target_detail(const struct nn_expr *e, int tc_mark)
{
	const unsigned char *i = e->info;

	if (!strcmp(e->name, "CT"))
		return tc_mark && (e->infolen < 2 || (i && i[0] & 0x10));
	if (!strcmp(e->name, "CONNMARK") && e->rev >= 3)
		return e->rev > 3 || e->infolen < 16 || (!i[14] && i[15] & 2);
	return 0;
}

/* [off, off + len) lies in one of the ranges (pairs of from, to) */
static inline int nn_in(unsigned int off, unsigned int len, const unsigned char *r, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i += 2)
		if (off >= r[i] && off + len <= r[i + 1])
			return 1;
	return 0;
}

/* header bytes that stay the same over a connection: v4 protocol and addresses;
 * v6 next header, addresses; transport ports and ICMP type/code; the link layer */
static inline int nn_payload_stable(unsigned char nfproto, unsigned int base, unsigned int off, unsigned int len)
{
	static const unsigned char v4[] = { 9, 10, 12, 20 }, v6[] = { 6, 7, 8, 40 };

	switch (base) {
	case NN_PL_LL:
		return 1;
	case NN_PL_NETWORK:
		if (nfproto == NN_IPV4)
			return nn_in(off, len, v4, NN_N(v4));
		if (nfproto == NN_IPV6)
			return nn_in(off, len, v6, NN_N(v6));
		return nn_in(off, len, v4, NN_N(v4)) && nn_in(off, len, v6, NN_N(v6));
	case NN_PL_TRANSPORT:
		return off + len <= 4;
	}
	return 0;
}

/* a load whose value is the same for every packet of a connection */
static inline int nn_load_conn(const struct nn_rule *r, const struct nn_expr *e, int tc_mark)
{
	/* meta: protocol, mark, interfaces and their names/types/groups/kinds, nfproto, l4proto,
	 * bridge ports and vlan, secpath, vrf; ct: state, direction, status, mark, helper, l3proto,
	 * tuple, zone, id */
	static const unsigned long long meta = 1ULL << 1 | 1ULL << 3 | 0x3f0ULL | 1ULL << 15 | 1ULL << 16 |
		1ULL << 17 | 1ULL << 18 | 1ULL << 21 | 1ULL << 22 | 0x3e000000ULL | 1ULL << 33 | 1ULL << 34;
	static const unsigned long long ct = 0xfULL | 1ULL << 6 | 0x1f80ULL | 1ULL << 17 | 0xf80000ULL;

	if (!strcmp(e->name, "meta"))
		return e->key == NN_META_MARK ? !tc_mark : e->key < 64 && meta >> e->key & 1;
	if (!strcmp(e->name, "ct"))
		return e->key == NN_CT_MARK ? !tc_mark : e->key < 64 && ct >> e->key & 1;
	if (!strcmp(e->name, "payload"))
		return nn_payload_stable(r->nfproto, e->base, e->offset, e->len);
	if (!strcmp(e->name, "rt"))
		return e->key != NN_RT_CLASSID;
	return !strcmp(e->name, "fib") || !strcmp(e->name, "xfrm");
}

static inline int nn_is_queue(const struct nn_expr *e)
{
	return (e->kind == NN_STMT && !strcmp(e->name, "queue")) ||
	       (e->kind == NN_TARGET && !strcmp(e->name, "NFQUEUE")) ||
	       (e->kind == NN_IMMEDIATE && e->dreg == 0 && e->verdict >= 0 && (e->verdict & NN_VERDICT_MASK) == NN_QUEUE);
}

/* expression i loads the bytes a later payload write of the rule rewrites in place: part of it */
static inline int nn_rmw_read(const struct nn_rule *r, const struct nn_expr *x, unsigned int i)
{
	unsigned int j;

	for (j = i + 1; j < r->nexpr; j++)
		if (x[j].kind == NN_SET && !strcmp(x[j].name, "payload") && x[j].nsrc == 1 && x[j].src[0] == i)
			return nn_is_payload(&x[i], x[j].base, x[j].offset, x[j].len);
	return 0;
}

/*
 * NN_LV_* of expression i of r; tc_mark as for nn_xt_match_conn. The one judgement behind perpkt's
 * pins and the stability ttlkeep and dscpkeep learn under.
 */
static inline int nn_level(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int i, int tc_mark)
{
	const struct nn_expr *x = nn_rule_x(rs, r), *e = &x[i], *s;
	struct nn_rw w;

	if (e->sreg != NN_NOREG && !e->nsrc)
		return NN_LV_PKT;	/* a register this rule did not write */
	switch (e->kind) {
	case NN_LOAD:
		if (!strcmp(e->name, "numgen") || (!strcmp(e->name, "meta") && e->key == NN_META_PRANDOM))
			return NN_LV_RAND;
		return nn_load_conn(r, e, tc_mark) || nn_rmw_read(r, x, i) ? NN_LV_CONN : NN_LV_PKT;
	case NN_IMMEDIATE:
		return nn_is_queue(e) ? NN_LV_PKT : NN_LV_CONN;
	case NN_BITWISE:
	case NN_BYTEORDER:
	case NN_CMP:
	case NN_RANGE:
	case NN_LOOKUP:
		return NN_LV_CONN;
	case NN_SET:
		if (!strcmp(e->name, "meta"))
			return e->key == NN_META_MARK ? NN_LV_CONN : NN_LV_PKT;
		if (!strcmp(e->name, "ct")) {
			s = nn_src(r, x, e);
			/* zone from the mark while tc can write it */
			if (e->key == NN_CT_ZONE)
				return tc_mark && !(s && s->kind == NN_IMMEDIATE) ? NN_LV_PKT : NN_LV_CONN;
			return e->key == NN_CT_MARK || e->key == NN_CT_EVENTMASK ? NN_LV_CONN : NN_LV_PKT;
		}
		if (!strcmp(e->name, "payload"))
			return nn_rewrite(rs, r, i, &w) ? NN_LV_RW : NN_LV_PKT;
		/* tcp option maxseg: xt TCPMSS enforced a SYN match, nft does not */
		if (!strcmp(e->name, "exthdr") && e->base == NN_EXTHDR_TCP && e->key == NN_TCPOPT_MAXSEG && r->syn)
			return NN_LV_CONN;
		return NN_LV_PKT;
	case NN_STMT:
		if (!strcmp(e->name, "counter") || !strcmp(e->name, "last"))
			return NN_LV_COUNT;
		if (!strcmp(e->name, "objref"))	/* counter; ct helper, timeout, expectation */
			return e->set != NN_NONE ? NN_LV_PKT : e->key == NN_OBJ_COUNTER ? NN_LV_COUNT :
			       e->key == NN_OBJ_CT_HELPER || e->key == NN_OBJ_CT_TIMEOUT ||
			       e->key == NN_OBJ_CT_EXPECT ? NN_LV_CONN : NN_LV_PKT;
		return nn_name_in(e->name, nn_conn_stmts, NN_N(nn_conn_stmts)) ? NN_LV_CONN : NN_LV_PKT;
	case NN_MATCH:
		if (!strcmp(e->name, "statistic"))
			return NN_LV_RAND;
		return nn_xt_match_conn(e->name, nn_xt_match_detail(e), tc_mark) ? NN_LV_CONN : NN_LV_PKT;
	case NN_TARGET:
		if (nn_rewrite(rs, r, i, &w))
			return NN_LV_RW;
		return nn_xt_target_conn(e->name, nn_xt_target_detail(e, tc_mark)) ? NN_LV_CONN : NN_LV_PKT;
	}
	return NN_LV_PKT;
}

/*
 * The rewrite at expression i of r is applied to every packet of a connection alike: the rule is
 * not limited to first or SYN packets and nothing before i lets some packets of a connection
 * through and not others. A rewrite reached only by some packets is left to perpkt, which pins
 * those connections at the first such element (or at the jump that led here).
 */
static inline int nn_rw_stable(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int i, int tc_mark)
{
	unsigned int j;
	int k;

	if (r->first || r->syn)
		return 0;
	for (j = 0; j < i; j++) {
		k = nn_level(rs, r, j, tc_mark);
		if (k != NN_LV_CONN && k != NN_LV_COUNT && k != NN_LV_RW)
			return 0;
	}
	return 1;
}

#define NN_FAM_IP	(NN_FAM_IPV4 | NN_FAM_IPV6)

/* IP families (NN_FAM_*) whose connections the rule can see */
static inline unsigned int nn_rule_fams(const struct nn_ruleset *rs, const struct nn_rule *r)
{
	const struct nn_chain *c = &rs->chains[r->chain];
	unsigned int f = c->fams & NN_FAM_NETDEV ? NN_FAM_IP : c->fams & NN_FAM_IP;

	if (r->nfproto == NN_IPV4)
		f &= NN_FAM_IPV4;
	else if (r->nfproto == NN_IPV6)
		f &= NN_FAM_IPV6;
	return f;
}

/*
 * A site ttlkeep or dscpkeep learns from: a rewrite of kinds (bit per NN_RW_*) with a data path
 * copy; stable: applied to every packet of a connection alike. A rule seen only by families with
 * iptables-legacy rules: none, perpkt keeps all their connections.
 */
static inline int nn_rw_site(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int i,
			     unsigned int kinds, int stable, struct nn_rw *w)
{
	if (!(nn_rule_fams(rs, r) & ~rs->legacy) || !nn_rule_x(rs, r)[i].dp)
		return 0;
	/* a mark written per packet only adds perpkt pins, and dscpkeep learns from no pinned connection */
	return kinds & 1U << nn_rewrite(rs, r, i, w) && (!stable || nn_rw_stable(rs, r, i, 0));
}

#endif

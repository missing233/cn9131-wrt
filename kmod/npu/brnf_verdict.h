/* SPDX-License-Identifier: GPL-2.0 */
/*
 * brnf verdict: whether the PREROUTING, FORWARD and POSTROUTING base chains accept every IP frame a
 * bridge forwards and do nothing else to it (bridge-nf-call-* on), so hardware may forward them.
 * Three-valued walk of the nf_tables rule set (npu_nft.h) over the class of bridged frames:
 * a condition is NO, YES or MAYBE. Device names, family, physdev and verdict map elements keyed on
 * those are exact; addresses, ports and conntrack state are MAYBE.
 */
#ifndef NPU_BRNF_VERDICT_H
#define NPU_BRNF_VERDICT_H

#include "npu_nft.h"
#include "rule_scope.h"
#include "rule_level.h"

#define BV_IFNAM 16
#define BV_NAME 24
#define BV_WHY 160
#define BV_GUARD_MAX 8

enum { BV_NO, BV_MAYBE, BV_YES };
enum { BV_PRE, BV_FWD, BV_POST, BV_STAGES };

static const unsigned char bv_hooknum[BV_STAGES] = { NN_PRE_ROUTING, NN_FORWARD, NN_POST_ROUTING };

struct bv_addr {
	unsigned char a[16];
	signed char len;	/* prefix length, 0 = any address, -1 = mask is not a prefix */
	unsigned char inv;
};

struct bv_prefix {
	unsigned char a[16];
	unsigned char len;
};

/* frames taken out of the class: source or destination inside a prefix, destination a local address */
struct bv_guard {
	unsigned char nsrc, ndst, local;
	struct bv_prefix src[BV_GUARD_MAX], dst[BV_GUARD_MAX];
};

/* xt_physdev_info (uapi): physindev, in_mask, physoutdev, out_mask, invert at 64, bitmask at 65 */
#define BV_PHYSDEV_IN 0x01
#define BV_PHYSDEV_OUT 0x02
#define BV_PHYSDEV_BRIDGED 0x04
#define BV_PHYSDEV_ISIN 0x08
#define BV_PHYSDEV_ISOUT 0x10
#define BV_PHYSDEV_INFO 66

struct bv_physdev {
	char in[BV_IFNAM], out[BV_IFNAM];
	unsigned char in_mask[BV_IFNAM], out_mask[BV_IFNAM];
	unsigned char invert, bitmask;
};

/*
 * The expressions of a rule in the order nft_do_chain meets them, each as a condition over the
 * class or a statement. ACT: a statement that changes the frame, its connection or some state;
 * UNKNOWN: an expression not read. Both fail the proof where a frame of the class reaches them.
 */
enum {
	BV_M_PURE, BV_M_YES, BV_M_NO, BV_M_NAME, BV_M_ELEM, BV_M_ADDR, BV_M_PHYSDEV, BV_M_DSTLOCAL,
	BV_M_MARK, BV_M_ACT, BV_M_UNKNOWN,
};

struct bv_match {
	unsigned char kind;
	unsigned char key;	/* BV_M_NAME, BV_M_ELEM: the meta key of the source, 0 = not exact */
	unsigned char inv;	/* BV_M_MARK */
	unsigned char dst;	/* BV_M_ADDR: destination */
	unsigned int expr;	/* BV_M_NAME, BV_M_ELEM: the predicate or the map lookup, in rs->exprs */
	unsigned int elem;	/* BV_M_ELEM: in rs->elems */
	unsigned int physdev;	/* BV_M_PHYSDEV: in bv_table.physdev */
	unsigned int mark, mask;	/* BV_M_MARK */
	struct bv_addr addr;	/* BV_M_ADDR */
	char name[BV_NAME];	/* BV_M_ACT, BV_M_UNKNOWN: the element reported */
};

enum { BV_T_CONTINUE, BV_T_ACCEPT, BV_T_RETURN, BV_T_JUMP, BV_T_GOTO, BV_T_COUNT, BV_T_EFFECT };

struct bv_rule {
	unsigned char target;
	unsigned char ct;	/* decides how the connection is tracked when it runs before conntrack */
	unsigned short nmatch;
	unsigned int match;	/* first match in bv_table.match */
	unsigned int chain;	/* BV_T_JUMP, BV_T_GOTO: in rs->chains */
	unsigned int rule;	/* in rs->rules */
	char tname[BV_NAME];	/* BV_T_EFFECT, BV_T_COUNT: the element reported */
};

struct bv_chain {
	unsigned int first, n;	/* rules; a base chain's policy is not one of them */
	unsigned char base, policy_drop;
};

struct bv_frame {
	unsigned int chain, i;
	unsigned int fall;	/* some frames may already have left the chain by a return */
};

/* The chains one IP family runs (its own and inet), indexed as rs->chains; other chains are
 * empty. Arrays sized by bv_size; chain, stack and memo rs->nchain entries each. */
struct bv_table {
	const struct nn_ruleset *rs;
	unsigned char family;	/* NN_IPV4 or NN_IPV6 */
	unsigned int alen;	/* address bytes */
	struct bv_chain *chain;
	unsigned int nchain;
	struct bv_rule *rule;
	unsigned int nrule;
	struct bv_match *match;
	unsigned int nmatch;
	struct bv_physdev *physdev;
	unsigned int nphysdev;
	struct bv_frame *stack;
	unsigned char *memo;
};

/* The frames a bridge forwards. in[0] is the bridge, in[1..] the VLAN devices on it when one can
 * be the input device (bv_vlan_in); pin/pout fix the ingress/egress port, -1 = any port. */
struct bv_class {
	const char (*in)[BV_IFNAM];
	unsigned int nin;
	const char (*port)[BV_IFNAM];
	unsigned int nport;
	int pin, pout;
	const struct bv_guard *guard;
	unsigned int mark;	/* bits of the frame mark that may be set (bv_mark_bits) */
};

/* one base chain at one stage */
struct bv_hook {
	struct bv_table *table;
	unsigned int chain;
	int stage;
};

struct bv_fail {
	char why[BV_WHY];
	int cand;		/* a condition that would keep the failing path off: 0 none, 1 src, 2 dst, 3 dst-local */
	int unknown;		/* the path reaches an expression not read */
	struct bv_prefix p;
};

struct bv_verdict {
	unsigned char filter, unknown, raw_ct, guarded;
	char why[BV_WHY];
	struct bv_guard guard;
};

static inline int bv_and(int a, int b)
{
	return a < b ? a : b;
}

static inline int bv_inv(int v, int inv)
{
	return inv ? BV_YES - v : v;
}

static inline const char *bv_family_name(unsigned char family)
{
	switch (family) {
	case NN_INET: return "inet";
	case NN_IPV4: return "ip";
	case NN_ARP: return "arp";
	case NN_NETDEV: return "netdev";
	case NN_BRIDGE: return "bridge";
	case NN_IPV6: return "ip6";
	}
	return "unspec";
}

/* "<family>:<table>/<chain>/<handle>/<element>", "<family>:<table>/<chain>/policy" without a rule */
static inline void bv_where(char *buf, unsigned int len, const struct nn_ruleset *rs, unsigned int chain,
			    const struct nn_rule *r, const char *elem)
{
	const struct nn_chain *c = &rs->chains[chain];

	if (r)
		snprintf(buf, len, "%s:%s/%s/%llu/%s", bv_family_name(c->family), c->table, c->name, r->handle, elem);
	else
		snprintf(buf, len, "%s:%s/%s/policy", bv_family_name(c->family), c->table, c->name);
}

static inline void bv_addr_set(struct bv_addr *d, const unsigned char *addr, const unsigned char *mask,
			       unsigned int n, int inv)
{
	unsigned int i;
	unsigned char m;
	int len = 0;

	memset(d, 0, sizeof(*d));
	for (i = 0; i < n; i++)
		d->a[i] = addr[i] & mask[i];
	for (i = 0; i < n && mask[i] == 0xff; i++)
		len += 8;
	if (i < n) {
		for (m = mask[i]; m & 0x80; m <<= 1)
			len++;
		if (m)
			len = -1;
		for (i++; i < n; i++)
			if (mask[i])
				len = -1;
	}
	d->len = len;
	d->inv = !!inv;
}

/* ---- nft_compat: xt matches and targets (uapi layouts, checked in sub_brnf.c) ---- */

#define BV_POLICY_FLAGS		304	/* xt_policy_info.flags */
#define BV_POLICY_MATCH_NONE	0x4
#define BV_ADDRTYPE_LOCAL	0x4	/* 1 << RTN_LOCAL */
#define BV_ADDRTYPE_INVERT_DEST	0x2
#define BV_RECENT_CHECK_SET	8	/* xt_recent_mtinfo.check_set */
#define BV_RECENT_WRITES	(0x02 | 0x04 | 0x08 | 0x20)	/* SET, UPDATE, REMOVE, REAP */
#define BV_STATISTIC_NTH	1
#define BV_SET3_PACKETS_OP	8	/* xt_set_info_match_v3 */
#define BV_SET3_BYTES_OP	24
#define BV_SET4_PACKETS_OP	16	/* xt_set_info_match_v4 */
#define BV_SET4_BYTES_OP	32
#define BV_BPF_BYTECODE		0
#define BV_SOCKET_RESTORESKMARK	0x4
#define BV_CT_NOTRACK		0x1	/* xt_ct_target_info.flags */

static inline unsigned int bv_u16(const unsigned char *p)
{
	unsigned short v;

	memcpy(&v, p, 2);
	return v;
}

static inline int bv_info_has(const struct nn_expr *e, unsigned int len)
{
	return e->info && e->infolen >= len;
}

static inline int bv_set_counts(const struct nn_expr *e, unsigned int p, unsigned int b)
{
	const unsigned char *in = e->info;

	return !bv_info_has(e, b + 1) || in[p] || in[b];
}

/* Matches that only read the packet or its connection. recent, statistic, set, bpf and socket
 * have options that write state or the packet: bv_match_detail. */
static const char *const bv_pure_matches[] = {
	"tcp", "udp", "icmp", "icmp6", "multiport", "iprange", "mac", "conntrack", "state",
	"connmark", "helper", "set", "length", "ttl", "hl", "dscp", "tos", "ecn", "pkttype", "tcpmss",
	"ah", "esp", "frag", "hbh", "dst", "rt", "mh", "ipv6header", "u32", "string", "bpf", "time",
	"devgroup", "realm", "rpfilter", "socket", "recent", "statistic", "connbytes", "rateest", "cpu",
};

/* policy: "--pol none"; addrtype: requires a local destination, nothing inverted; a pure match:
 * this instance changes state or reads what earlier packets left (recent --set, statistic
 * --mode nth, set counters, an eBPF program that can write maps, socket --restore-skmark) */
static inline int bv_match_detail(const struct nn_expr *e)
{
	const unsigned char *in = e->info;

	if (!strcmp(e->name, "policy"))
		return bv_info_has(e, BV_POLICY_FLAGS + 2) && bv_u16(in + BV_POLICY_FLAGS) & BV_POLICY_MATCH_NONE;
	if (!strcmp(e->name, "addrtype")) {
		if (e->rev)	/* xt_addrtype_info_v1: source, dest, flags */
			return bv_info_has(e, 8) && bv_u16(in + 2) == BV_ADDRTYPE_LOCAL &&
			       !(nn_u32(in + 4) & BV_ADDRTYPE_INVERT_DEST);
		return bv_info_has(e, 12) && bv_u16(in + 2) == BV_ADDRTYPE_LOCAL && !nn_u32(in + 8);
	}
	if (!strcmp(e->name, "recent"))
		return !bv_info_has(e, BV_RECENT_CHECK_SET + 1) || in[BV_RECENT_CHECK_SET] & BV_RECENT_WRITES;
	if (!strcmp(e->name, "statistic"))
		return !bv_info_has(e, 2) || bv_u16(in) == BV_STATISTIC_NTH;
	if (!strcmp(e->name, "set") && e->rev == 3)
		return bv_set_counts(e, BV_SET3_PACKETS_OP, BV_SET3_BYTES_OP);
	if (!strcmp(e->name, "set") && e->rev >= 4)
		return bv_set_counts(e, BV_SET4_PACKETS_OP, BV_SET4_BYTES_OP);
	if (!strcmp(e->name, "bpf"))
		return e->rev && (!bv_info_has(e, 2) || bv_u16(in) != BV_BPF_BYTECODE);
	if (!strcmp(e->name, "socket"))
		return e->rev && (!bv_info_has(e, 1) || in[0] & BV_SOCKET_RESTORESKMARK);
	return 0;
}

/* ---- hooks ---- */

enum { BV_H_PASS, BV_H_NFT, BV_H_UNKNOWN };

/* nf_tables base chains, and nf_nat, which runs the nat chains for the first packet of a
 * connection: the rule set says what they do */
static const char *const bv_nft_hooks[] = {
	"nft_do_chain_ipv4 [nf_tables]", "nft_do_chain_ipv6 [nf_tables]", "nft_do_chain_inet [nf_tables]",
	"nf_nat_ipv4_pre_routing [nf_nat]", "nf_nat_ipv4_out [nf_nat]",
	"nf_nat_ipv6_in [nf_nat]", "nf_nat_ipv6_out [nf_nat]",
};
/* Hooks that decide nothing about a well-formed frame: defragmentation and connection tracking,
 * br_netfilter's guard against a second PREROUTING pass, and the vendor hooks, which keep
 * offload state and act only on connection flags no component of this system sets. */
static const char *const bv_pass_hooks[] = {
	"ipv4_conntrack_defrag [nf_defrag_ipv4]", "ipv6_defrag [nf_defrag_ipv6]",
	"ipv4_conntrack_in [nf_conntrack]", "ipv6_conntrack_in [nf_conntrack]", "nf_confirm [nf_conntrack]",
	"ip_sabotage_in [br_netfilter]",
	"pre_conntrack_init_pre_routing [sfos_hooks]", "post_conntrack_init_pre_routing [sfos_hooks]",
	"post_conntrack_confirm [sfos_hooks]",
};

/* sym: an IP hook function as "%ps" prints it, "name" or "name [module]". The hooks of npu.ko
 * record and pin, they never drop or rewrite. An iptables-legacy table hook is not judged. */
static inline int bv_hook_kind(const char *sym)
{
	const char *mod = strchr(sym, ' ');

	if (nn_name_in(sym, bv_nft_hooks, sizeof(bv_nft_hooks) / sizeof(bv_nft_hooks[0])))
		return BV_H_NFT;
	if (nn_name_in(sym, bv_pass_hooks, sizeof(bv_pass_hooks) / sizeof(bv_pass_hooks[0])) ||
	    (mod && !strcmp(mod, " [npu]")))
		return BV_H_PASS;
	return BV_H_UNKNOWN;
}

/* A hook of the bridge family. br_netfilter and npu.ko leave frames and mark alone; nf_tables
 * bridge chains are in the rule set (bv_bridge_firewall); anything else, ebtables-legacy
 * included, is not judged. */
static inline int bv_bridge_hook_kind(const char *sym)
{
	const char *mod = strchr(sym, ' ');

	if (!strcmp(sym, "nft_do_chain_bridge [nf_tables]"))
		return BV_H_NFT;
	if (mod && (!strcmp(mod, " [br_netfilter]") || !strcmp(mod, " [npu]")))
		return BV_H_PASS;
	return BV_H_UNKNOWN;
}

/* ---- the host bridge firewall ---- */

/*
 * A frame the switch forwards never meets a bridge chain, a netdev chain or an inet ingress chain,
 * so a rule in one, or a base chain whose policy is not accept, needs the frames on the CPU.
 * Dormant tables are not in the rule set. 1 with the first such place in where, else 0.
 */
static inline int bv_bridge_firewall(const struct nn_ruleset *rs, char *where, unsigned int len)
{
	unsigned int i;

	for (i = 0; i < rs->nchain; i++) {
		const struct nn_chain *c = &rs->chains[i];

		if (!(c->family == NN_BRIDGE || c->family == NN_NETDEV ||
		      (c->family == NN_INET && c->base && c->hook == NN_INGRESS)))
			continue;
		if (c->nrule) {
			snprintf(where, len, "%s:%s/%s/%llu", bv_family_name(c->family), c->table, c->name,
				 rs->rules[c->rule].handle);
			return 1;
		}
		if (c->base && c->policy != NN_ACCEPT) {
			bv_where(where, len, rs, i, NULL, NULL);
			return 1;
		}
	}
	return 0;
}

/*
 * A rule of a bridge chain, or of a chain reached from a netdev, ingress or egress hook, whose
 * outcome can differ between frames of one connection (offload sees only the first frames).
 * 1 with the first such element in where, else 0.
 */
static inline int bv_bridge_perpkt(const struct nn_ruleset *rs, char *where, unsigned int len)
{
	unsigned int i, j;

	for (i = 0; i < rs->nrule; i++) {
		const struct nn_rule *r = &rs->rules[i];
		const struct nn_expr *x = nn_rule_x(rs, r);
		int counter = -1, acts = 0;

		const struct nn_chain *c = &rs->chains[r->chain];

		if (!(c->family == NN_BRIDGE || c->fams & NN_FAM_NETDEV ||
		      c->hooks & (1U << NN_INGRESS | 1U << NN_EGRESS)))
			continue;
		for (j = 0; j < r->nexpr; j++) {
			int k = nn_level(rs, r, j, 1);

			if (k == NN_LV_COUNT) {
				if (counter < 0)
					counter = j;
				continue;
			}
			if (k != NN_LV_CONN) {
				bv_where(where, len, rs, r->chain, r, x[j].name);
				return 1;
			}
			acts |= x[j].kind == NN_SET || x[j].kind == NN_TARGET || x[j].kind == NN_STMT ||
				((x[j].kind == NN_IMMEDIATE || x[j].kind == NN_LOOKUP) && x[j].dreg == 0);
		}
		if (counter >= 0 && !acts) {
			bv_where(where, len, rs, r->chain, r, x[counter].name);
			return 1;
		}
	}
	return 0;
}

/* ---- the mark of a bridged frame ---- */

/*
 * Hardware ports hand frames up with mark 0. Mark writers outside the IP chains: sfos_hooks
 * (low 16 bits of the ct mark, in PREROUTING), tc and netdev hooks, bridge chains and hooks.
 */
#define BV_MARK_CT 0x0000ffffU

static inline unsigned int bv_mark_bits(int any)
{
	return any ? ~0U : BV_MARK_CT;
}

/* mark & mask == value over the marks whose bits outside may are 0 */
static inline int bv_mark(const struct bv_match *m, unsigned int may)
{
	unsigned int open = m->mask & may;

	return bv_inv(m->mark & ~open ? BV_NO : open ? BV_MAYBE : BV_YES, m->inv);
}

/* Whether a VLAN device on the bridge can be the input device a rule sees. br_netfilter names
 * one only with bridge-nf-pass-vlan-input-dev on and for a frame that carries a tag, and a tagged
 * frame reaches the IP hooks only through bridge-nf-filter-vlan-tagged or, as PPPoE,
 * bridge-nf-filter-pppoe-tagged. Otherwise the input device is the bridge. */
static inline int bv_vlan_in(int pass_vlan_indev, int filter_vlan_tagged, int filter_pppoe_tagged)
{
	return pass_vlan_indev && (filter_vlan_tagged || filter_pppoe_tagged);
}

/* ---- rule set -> table ---- */


/* the chains a family's frames run: its own and inet */
static inline int bv_family_chain(const struct nn_chain *c, unsigned char family)
{
	return c->family == family || c->family == NN_INET;
}

/* the verdict map lookup of a rule, NN_NONE none */
static inline unsigned int bv_vmap(const struct nn_ruleset *rs, const struct nn_rule *r)
{
	const struct nn_expr *x = nn_rule_x(rs, r);
	unsigned int i;

	for (i = 0; i < r->nexpr; i++)
		if (x[i].kind == NN_LOOKUP && x[i].dreg == 0)
			return i;
	return NN_NONE;
}

/* rules a rule of the rule set becomes: one per element of a verdict map whose elements are known */
static inline unsigned int bv_copies(const struct nn_ruleset *rs, const struct nn_rule *r, unsigned int *vmap)
{
	const struct nn_set *s;

	*vmap = bv_vmap(rs, r);
	if (*vmap == NN_NONE)
		return 1;
	s = &rs->sets[nn_rule_x(rs, r)[*vmap].set];
	return s->read && !s->partial && s->nelem ? s->nelem : 1;
}

/* rules bv_build writes for family; matches and physdev records, at most */
static inline void bv_size(const struct nn_ruleset *rs, unsigned char family, unsigned int *nrule,
			   unsigned int *nmatch, unsigned int *nphysdev)
{
	unsigned int i, k, v, j;

	*nrule = *nmatch = *nphysdev = 0;
	for (i = 0; i < rs->nrule; i++) {
		const struct nn_rule *r = &rs->rules[i];
		const struct nn_expr *x = nn_rule_x(rs, r);

		if (!bv_family_chain(&rs->chains[r->chain], family))
			continue;
		k = bv_copies(rs, r, &v);
		*nrule += k;
		*nmatch += k * (r->nexpr + 1);
		for (j = 0; j < r->nexpr; j++)
			*nphysdev += k * (x[j].kind == NN_MATCH && !strcmp(x[j].name, "physdev"));
	}
}

/* a load whose value is the same for every frame of the class at a stage */
static inline int bv_exact_load(const struct nn_expr *s)
{
	return nn_is_load(s, "meta", NN_META_IIFNAME) || nn_is_load(s, "meta", NN_META_OIFNAME) ||
	       nn_is_load(s, "meta", NN_META_NFPROTO);
}

static inline int bv_addr_load(const struct nn_expr *s, unsigned int alen, int *dst)
{
	unsigned int src_off = alen == 4 ? 12 : 8, dst_off = alen == 4 ? 16 : 24;

	if (!s || s->kind != NN_LOAD || strcmp(s->name, "payload") || s->base != NN_PL_NETWORK ||
	    !s->len || s->len > alen)
		return 0;
	*dst = s->offset == dst_off;
	return s->offset == src_off || s->offset == dst_off;
}

/* one source, no transform but a mask */
static inline int bv_plain(const struct nn_expr *e, unsigned int len)
{
	unsigned int i;

	if (e->nsrc != 1 || e->xform)
		return 0;
	for (i = 0; i < len && i < NN_DATA; i++)
		if (e->xor[i])
			return 0;
	return 1;
}

/* A predicate: exact over device names and the family, mark and address conditions, else MAYBE */
static inline void bv_predicate(const struct bv_table *t, const struct nn_rule *r, const struct nn_expr *x,
				unsigned int i, struct bv_match *m)
{
	const struct nn_expr *e = &x[i], *s = nn_src(r, x, e);
	unsigned char mask[16];
	int dst;

	m->kind = BV_M_PURE;
	if (bv_exact_load(s) && e->nsrc == 1 && !e->xform) {
		m->kind = BV_M_NAME;
		m->key = s->key;
		m->expr = r->expr + i;
	} else if (e->kind == NN_CMP && (e->op == NN_CMP_EQ || e->op == NN_CMP_NEQ) &&
		   nn_is_load(s, "meta", NN_META_MARK) && bv_plain(e, 4)) {
		m->kind = BV_M_MARK;
		m->mark = nn_u32(e->data);
		m->mask = nn_u32(e->mask);
		m->inv = e->op == NN_CMP_NEQ;
	} else if (e->kind == NN_CMP && (e->op == NN_CMP_EQ || e->op == NN_CMP_NEQ) &&
		   bv_addr_load(s, t->alen, &dst) && bv_plain(e, s->len)) {
		memset(mask, 0, sizeof(mask));
		memcpy(mask, e->mask, s->len);
		m->kind = BV_M_ADDR;
		m->dst = dst;
		bv_addr_set(&m->addr, e->data, mask, t->alen, e->op == NN_CMP_NEQ);
	}
}

static inline void bv_name(struct bv_match *m, int kind, const char *name)
{
	m->kind = kind;
	snprintf(m->name, sizeof(m->name), "%s", name);
}

/* a compat match */
static inline void bv_xt_match(struct bv_table *t, const struct nn_expr *e, struct bv_match *m)
{
	const unsigned char *in = e->info;
	int detail = bv_match_detail(e);

	if (!strcmp(e->name, "physdev")) {
		struct bv_physdev *p = &t->physdev[t->nphysdev];

		if (!bv_info_has(e, BV_PHYSDEV_INFO)) {
			bv_name(m, BV_M_UNKNOWN, e->name);
			return;
		}
		memcpy(p->in, in, BV_IFNAM);
		memcpy(p->in_mask, in + 16, BV_IFNAM);
		memcpy(p->out, in + 32, BV_IFNAM);
		memcpy(p->out_mask, in + 48, BV_IFNAM);
		p->invert = in[64];
		p->bitmask = in[65];
		m->kind = BV_M_PHYSDEV;
		m->physdev = t->nphysdev++;
	} else if (!strcmp(e->name, "comment")) {
		m->kind = BV_M_YES;
	} else if (!strcmp(e->name, "policy")) {
		m->kind = detail ? BV_M_YES : BV_M_NO;	/* a bridged frame has no IPsec state */
	} else if (!strcmp(e->name, "addrtype")) {
		m->kind = detail ? BV_M_DSTLOCAL : BV_M_PURE;
	} else if (!strcmp(e->name, "mark") && e->rev == 1 && bv_info_has(e, 9)) {
		/* xt_mark_mtinfo1: mark, mask, invert */
		m->kind = BV_M_MARK;
		m->mark = nn_u32(in);
		m->mask = nn_u32(in + 4);
		m->inv = !!in[8];
	} else if (!detail && nn_name_in(e->name, bv_pure_matches,
					 sizeof(bv_pure_matches) / sizeof(bv_pure_matches[0]))) {
		m->kind = BV_M_PURE;
	} else {
		bv_name(m, BV_M_ACT, e->name);
	}
}

/* 1 = the rule goes on after this verdict: nft_do_chain leaves a rule at anything but continue */
static inline int bv_verdict_target(struct bv_rule *br, int verdict, unsigned int chain)
{
	int v = verdict >= 0 ? (verdict & NN_VERDICT_MASK) : verdict;

	br->chain = chain;
	switch (v) {
	case NN_ACCEPT:
		br->target = BV_T_ACCEPT;
		return 0;
	case NN_RETURN:
		br->target = BV_T_RETURN;
		return 0;
	case NN_JUMP:
	case NN_GOTO:
		if (chain == NN_NONE)
			break;
		br->target = v == NN_JUMP ? BV_T_JUMP : BV_T_GOTO;
		return 0;
	case NN_CONTINUE:
	case NN_BREAK:
		br->target = BV_T_CONTINUE;
		return v == NN_CONTINUE;
	}
	br->target = BV_T_EFFECT;
	snprintf(br->tname, sizeof(br->tname), "%s", v == NN_DROP ? "drop" : v == NN_QUEUE ? "queue" : "verdict");
	return 0;
}

/*
 * One rule of chain ci as nft_do_chain runs it: the expressions of rule ri up to the first
 * verdict that is not continue, the verdict map lookup at vm taken as its element el (NN_NONE:
 * elements not known). A counter counts and nothing else, so a rule that only counts (no
 * verdict, nothing else done) is accounting that hardware forwarding would skip. A ct
 * statement before conntrack decides how the connection is tracked (bv_raw_ct); after it,
 * conntrack has attached the connection and notrack, ct zone and CT do nothing.
 */
static inline void bv_emit(struct bv_table *t, unsigned int ci, unsigned int ri, unsigned int vm, unsigned int el)
{
	const struct nn_ruleset *rs = t->rs;
	const struct nn_rule *r = &rs->rules[ri];
	const struct nn_expr *x = nn_rule_x(rs, r);
	struct bv_rule *br = &t->rule[t->nrule++];
	int early = rs->chains[ci].early, counted = 0, on = 1;
	unsigned int i;

	memset(br, 0, sizeof(*br));
	br->match = t->nmatch;
	br->rule = ri;
	br->target = BV_T_CONTINUE;
	for (i = 0; i < r->nexpr && on; i++) {
		const struct nn_expr *e = &x[i];
		struct bv_match *m = &t->match[t->nmatch];

		memset(m, 0, sizeof(*m));
		m->kind = BV_M_YES;
		if (e->kind == NN_LOOKUP && e->dreg == 0) {
			const struct nn_set *s = &rs->sets[e->set];

			t->nmatch++;
			if (i != vm || el == NN_NONE) {
				bv_name(m, BV_M_UNKNOWN, "vmap");
				break;
			}
			m->kind = BV_M_ELEM;
			m->expr = r->expr + i;
			m->elem = el;
			m->key = bv_exact_load(nn_src(r, x, e)) && bv_plain(e, s->klen) && !(s->flags & NN_SET_INTERVAL) ?
				 nn_src(r, x, e)->key : 0;
			on = bv_verdict_target(br, rs->elems[el].verdict, rs->elems[el].chain);
			continue;
		}
		switch (e->kind) {
		case NN_LOAD:
			if (!strcmp(e->name, "numgen") && e->key == NN_NUMGEN_INC)
				bv_name(m, BV_M_ACT, "numgen");
			break;
		case NN_BITWISE:
		case NN_BYTEORDER:
			break;
		case NN_IMMEDIATE:
			if (e->dreg == 0)
				on = bv_verdict_target(br, e->verdict, e->chain);
			break;
		case NN_CMP:
		case NN_RANGE:
		case NN_LOOKUP:
			bv_predicate(t, r, x, i, m);
			break;
		case NN_SET:
			if (!strcmp(e->name, "ct") && e->key == NN_CT_ZONE) {
				br->ct = 1;
				break;
			}
			snprintf(m->name, sizeof(m->name), "%s-set", e->name);
			m->kind = BV_M_ACT;
			break;
		case NN_STMT:
			if (!strcmp(e->name, "counter") || !strcmp(e->name, "last") ||
			    (!strcmp(e->name, "objref") && e->key == NN_OBJ_COUNTER)) {
				counted = 1;
			} else if (!strcmp(e->name, "notrack")) {
				br->ct = 1;
			} else {
				br->ct |= !strcmp(e->name, "objref") && (e->key == NN_OBJ_CT_HELPER ||
					  e->key == NN_OBJ_CT_TIMEOUT || e->key == NN_OBJ_CT_EXPECT);
				bv_name(m, BV_M_ACT, e->name);
			}
			break;
		case NN_MATCH:
			bv_xt_match(t, e, m);
			break;
		case NN_TARGET:
			if (!strcmp(e->name, "NOTRACK") || (!strcmp(e->name, "CT") && bv_info_has(e, 2) &&
							    bv_u16(e->info) & BV_CT_NOTRACK)) {
				br->ct = 1;
			} else if (!strcmp(e->name, "CT")) {
				br->ct = 1;
				if (early)
					bv_name(m, BV_M_ACT, e->name);
			} else {
				bv_name(m, BV_M_ACT, e->name);
			}
			break;
		default:
			bv_name(m, BV_M_UNKNOWN, e->name);
		}
		if (m->kind != BV_M_YES)
			t->nmatch++;
	}
	br->nmatch = t->nmatch - br->match;
	if (on && counted && !br->ct) {
		br->target = BV_T_COUNT;
		snprintf(br->tname, sizeof(br->tname), "accounting");
	}
}

/* Fills t (arrays sized by bv_size) with the chains family runs. The rule set has nn_rule_bind
 * and nn_scope applied. */
static inline void bv_build(struct bv_table *t, const struct nn_ruleset *rs, unsigned char family)
{
	unsigned int i, j, k, v, n;

	t->rs = rs;
	t->family = family;
	t->alen = family == NN_IPV4 ? 4 : 16;
	t->nchain = rs->nchain;
	t->nrule = t->nmatch = t->nphysdev = 0;
	for (i = 0; i < rs->nchain; i++) {
		const struct nn_chain *c = &rs->chains[i];
		struct bv_chain *bc = &t->chain[i];

		bc->first = t->nrule;
		bc->base = c->base;
		bc->policy_drop = c->base && c->policy != NN_ACCEPT;
		for (j = 0; bv_family_chain(c, family) && j < c->nrule; j++) {
			const struct nn_rule *r = &rs->rules[c->rule + j];
			const struct nn_set *s;

			n = bv_copies(rs, r, &v);
			if (v == NN_NONE) {
				bv_emit(t, i, c->rule + j, NN_NONE, NN_NONE);
				continue;
			}
			s = &rs->sets[nn_rule_x(rs, r)[v].set];
			if (!s->read || s->partial || !s->nelem) {
				bv_emit(t, i, c->rule + j, v, NN_NONE);	/* elements not known */
				continue;
			}
			for (k = 0; k < n; k++)
				bv_emit(t, i, c->rule + j, v, s->elem + k);
		}
		bc->n = t->nrule - bc->first;
	}
}

/* the base chains of family at the three stages in the order they run; NN_NONE when more than max */
static inline unsigned int bv_hooks(struct bv_table *t, struct bv_hook *h, unsigned int max)
{
	unsigned int s, i, n = 0, k, idx[64];

	for (s = 0; s < BV_STAGES; s++) {
		k = nn_base_chains(t->rs, t->family, bv_hooknum[s], idx, sizeof(idx) / sizeof(idx[0]));
		if (k == NN_NONE || n + k > max)
			return NN_NONE;
		for (i = 0; i < k; i++)
			h[n++] = (struct bv_hook){ .table = t, .chain = idx[i], .stage = s };
	}
	return n;
}

/* ---- three-valued conditions ---- */

static inline int bv_count(unsigned int hits, unsigned int n, int unknown)
{
	return unknown || (hits && hits < n) ? BV_MAYBE : hits ? BV_YES : BV_NO;
}

#define BV_VALUES 16

/* the values a device name or family load takes over the class at a stage, zero padded;
 * a hook without that device stores an all-zero name */
static inline unsigned int bv_values(const struct bv_table *t, unsigned int key, int stage, const struct bv_class *c,
				     unsigned char (*v)[BV_IFNAM])
{
	unsigned int i, n;

	memset(v[0], 0, BV_IFNAM);
	if (key == NN_META_NFPROTO) {
		v[0][0] = t->family;
		return 1;
	}
	if ((key == NN_META_IIFNAME && stage == BV_POST) || (key == NN_META_OIFNAME && stage == BV_PRE))
		return 1;
	n = key == NN_META_IIFNAME ? c->nin : 1;
	if (n > BV_VALUES)
		return 0;
	for (i = 0; i < n; i++)
		memcpy(v[i], c->in[i], BV_IFNAM);
	return n;
}

static inline int bv_name_value(const struct bv_table *t, const struct bv_match *m, int stage, const struct bv_class *c)
{
	const struct nn_ruleset *rs = t->rs;
	const struct nn_expr *e = &rs->exprs[m->expr];
	unsigned char v[BV_VALUES][BV_IFNAM], k[NN_DATA];
	unsigned int i, j, n, hits = 0, len;
	int unknown = 0, r;

	n = bv_values(t, m->key, stage, c, v);
	if (!n)
		return BV_MAYBE;
	for (i = 0; i < n; i++) {
		if (m->kind == BV_M_NAME) {
			r = nn_pred_on(rs, e, v[i]);
		} else {
			len = rs->sets[e->set].klen;
			for (j = 0; j < len; j++)
				k[j] = v[i][j] & e->mask[j];
			r = !memcmp(k, rs->elems[m->elem].key, len);
		}
		unknown |= r < 0;
		hits += r > 0;
	}
	return bv_count(hits, n, unknown);
}

static inline int bv_names(const char *name, const unsigned char *mask, const char (*dev)[BV_IFNAM],
			   unsigned int n)
{
	unsigned int i, j, hits = 0;

	for (i = 0; i < n; i++) {
		for (j = 0; j < BV_IFNAM; j++)
			if ((dev[i][j] ^ name[j]) & mask[j])
				break;
		hits += j == BV_IFNAM;
	}
	return !hits ? BV_NO : hits == n ? BV_YES : BV_MAYBE;
}

static inline int bv_prefix_has(const struct bv_prefix *p, const unsigned char *a, int len)
{
	unsigned int bytes = p->len / 8, bits = p->len % 8;

	if (len < p->len || memcmp(p->a, a, bytes))
		return 0;
	return !bits || !((p->a[bytes] ^ a[bytes]) >> (8 - bits));
}

static inline int bv_guarded(const struct bv_prefix *g, unsigned int n, const struct bv_addr *a)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (bv_prefix_has(&g[i], a->a, a->len))
			return 1;
	return 0;
}

static inline int bv_addr(const struct bv_addr *a, const struct bv_prefix *g, unsigned int n)
{
	if (!a->len)
		return bv_inv(BV_YES, a->inv);
	if (a->len > 0 && bv_guarded(g, n, a))
		return bv_inv(BV_NO, a->inv);
	return BV_MAYBE;
}

/* the ports of the class a physdev name selects */
static inline int bv_ports(const char *name, const unsigned char *mask, const struct bv_class *c, int fixed)
{
	return fixed >= 0 ? bv_names(name, mask, c->port + fixed, 1) : bv_names(name, mask, c->port, c->nport);
}

/* xt_physdev physdev_mt for a frame br_netfilter carries: the ingress port is always known, the
 * egress port from FORWARD on */
static inline int bv_physdev(const struct bv_physdev *p, int stage, const struct bv_class *c)
{
	int out = stage != BV_PRE, v = BV_YES;

	if (p->bitmask & BV_PHYSDEV_BRIDGED)
		v = bv_and(v, bv_inv(out ? BV_YES : BV_NO, p->invert & BV_PHYSDEV_BRIDGED));
	if (p->bitmask & BV_PHYSDEV_ISIN)
		v = bv_and(v, bv_inv(BV_YES, p->invert & BV_PHYSDEV_ISIN));
	if (p->bitmask & BV_PHYSDEV_ISOUT)
		v = bv_and(v, bv_inv(out ? BV_YES : BV_NO, p->invert & BV_PHYSDEV_ISOUT));
	if (p->bitmask & BV_PHYSDEV_IN)
		v = bv_and(v, bv_inv(bv_ports(p->in, p->in_mask, c, c->pin), p->invert & BV_PHYSDEV_IN));
	if (p->bitmask & BV_PHYSDEV_OUT)
		v = bv_and(v, !out ? BV_NO :
			   bv_inv(bv_ports(p->out, p->out_mask, c, c->pout), p->invert & BV_PHYSDEV_OUT));
	return v;
}

/* The rule over the class. nft runs the expressions in order and stops at the first predicate
 * that fails: a statement runs unless something before it is NO. *at = index of the first
 * statement that acts or is not known and runs, else -1. */
static inline int bv_rule_value(const struct bv_table *t, const struct bv_rule *r, int stage,
				const struct bv_class *c, int *at)
{
	const struct bv_guard *g = c->guard;
	unsigned int i;
	int v = BV_YES;

	*at = -1;
	for (i = 0; i < r->nmatch && v != BV_NO; i++) {
		const struct bv_match *m = &t->match[r->match + i];

		switch (m->kind) {
		case BV_M_YES:
			break;
		case BV_M_NO:
			v = BV_NO;
			break;
		case BV_M_NAME:
		case BV_M_ELEM:
			v = bv_and(v, m->key ? bv_name_value(t, m, stage, c) : BV_MAYBE);
			break;
		case BV_M_ADDR:
			v = bv_and(v, m->dst ? bv_addr(&m->addr, g ? g->dst : NULL, g ? g->ndst : 0) :
					       bv_addr(&m->addr, g ? g->src : NULL, g ? g->nsrc : 0));
			break;
		case BV_M_PHYSDEV:
			v = bv_and(v, bv_physdev(&t->physdev[m->physdev], stage, c));
			break;
		case BV_M_DSTLOCAL:
			v = bv_and(v, g && g->local ? BV_NO : BV_MAYBE);
			break;
		case BV_M_MARK:
			v = bv_and(v, bv_mark(m, c->mark));
			break;
		case BV_M_ACT:
		case BV_M_UNKNOWN:
			*at = i;
			return v;
		default:
			v = bv_and(v, BV_MAYBE);
		}
	}
	return v;
}

/* An address condition of the rule among its first n matches that a guard can take out of the
 * class: the longest plain prefix, else a local-destination match. */
static inline int bv_candidate(const struct bv_table *t, const struct bv_rule *r, unsigned int n,
			       const struct bv_guard *g, struct bv_fail *f)
{
	const struct bv_match *best = NULL;
	unsigned int i;
	int local = 0;

	for (i = 0; i < n; i++) {
		const struct bv_match *m = &t->match[r->match + i];

		if (m->kind == BV_M_ADDR && m->addr.len > 0 && !m->addr.inv &&
		    (!g || (m->dst ? g->ndst : g->nsrc) < BV_GUARD_MAX) && (!best || m->addr.len > best->addr.len))
			best = m;
		local |= m->kind == BV_M_DSTLOCAL && !(g && g->local);
	}
	if (best) {
		f->cand = best->dst ? 2 : 1;
		memcpy(f->p.a, best->addr.a, sizeof(f->p.a));
		f->p.len = best->addr.len;
		return 1;
	}
	if (local)
		f->cand = 3;
	return local;
}

enum { BV_C_NEW, BV_C_ACCEPT, BV_C_FALL };

/*
 * One base chain at one stage over the class: 0 = every frame is accepted and nothing else
 * happens to it, 1 = not provable, f says where. A user chain is judged once for the whole class.
 */
static inline int bv_eval(struct bv_table *t, unsigned int base, int stage, const struct bv_class *c,
			  struct bv_fail *f)
{
	const struct nn_ruleset *rs = t->rs;
	struct bv_frame *s = t->stack;
	int depth = 0, policy = 0, d, at = -1;
	const struct bv_rule *r;

	f->cand = 0;
	f->unknown = 0;
	memset(t->memo, BV_C_NEW, t->nchain);
	s[0].chain = base;
	s[0].i = 0;
	s[0].fall = 0;
	for (;;) {
		const struct bv_chain *ch = &t->chain[s[depth].chain];
		int res = BV_C_FALL, pushed = 0, v, sub;

		while (s[depth].i < ch->n) {
			r = &t->rule[ch->first + s[depth].i];
			v = bv_rule_value(t, r, stage, c, &at);
			if (at >= 0 || (v != BV_NO && (r->target == BV_T_EFFECT || r->target == BV_T_COUNT)))
				goto fail;
			if (v == BV_NO || r->target == BV_T_CONTINUE) {
				s[depth].i++;
			} else if (r->target == BV_T_ACCEPT || r->target == BV_T_RETURN) {
				if (v == BV_YES) {
					res = r->target == BV_T_ACCEPT ? BV_C_ACCEPT : BV_C_FALL;
					break;
				}
				s[depth].fall |= r->target == BV_T_RETURN;
				s[depth].i++;
			} else if ((sub = t->memo[r->chain]) == BV_C_NEW) {
				s[++depth].chain = r->chain;	/* this rule is looked at again with the result */
				s[depth].i = 0;
				s[depth].fall = 0;
				pushed = 1;
				break;
			} else if (v == BV_YES && (sub == BV_C_ACCEPT || r->target == BV_T_GOTO)) {
				res = sub;	/* a goto does not come back: what falls out leaves this chain too */
				break;
			} else {
				s[depth].fall |= r->target == BV_T_GOTO && sub == BV_C_FALL;
				s[depth].i++;
			}
		}
		if (pushed)
			continue;
		if (s[depth].fall)
			res = BV_C_FALL;
		if (!depth) {
			if (res == BV_C_ACCEPT || !ch->policy_drop)
				return 0;
			policy = 1;
			goto fail;
		}
		t->memo[s[depth].chain] = res;
		depth--;
	}
fail:
	if (policy) {
		bv_where(f->why, sizeof(f->why), rs, s[0].chain, NULL, NULL);
		return 1;
	}
	{
		const struct bv_chain *ch = &t->chain[s[depth].chain];

		r = &t->rule[ch->first + s[depth].i];
		bv_rule_value(t, r, stage, c, &at);
		f->unknown = at >= 0 && t->match[r->match + at].kind == BV_M_UNKNOWN;
		bv_where(f->why, sizeof(f->why), rs, s[depth].chain, &rs->rules[r->rule],
			 at >= 0 ? t->match[r->match + at].name : r->tname);
		/* the failing rule, then the jumps that led to its chain */
		if (!bv_candidate(t, r, at >= 0 ? (unsigned int)at : r->nmatch, c->guard, f))
			for (d = depth - 1; d >= 0; d--) {
				ch = &t->chain[s[d].chain];
				r = &t->rule[ch->first + s[d].i];
				if (bv_candidate(t, r, r->nmatch, c->guard, f))
					break;
			}
		return 1;
	}
}

/* A base chain that runs before connection tracking in PREROUTING: a ct statement a frame of the
 * class may reach decides how its connection is tracked, which a tracker attached earlier would
 * preempt. */
static inline int bv_raw_ct(struct bv_table *t, unsigned int base, const struct bv_class *c)
{
	struct bv_frame *s = t->stack;
	int depth = 0, at;

	memset(t->memo, 0, t->nchain);
	s[0].chain = base;
	s[0].i = 0;
	t->memo[base] = 1;
	while (depth >= 0) {
		const struct bv_chain *ch = &t->chain[s[depth].chain];
		const struct bv_rule *r;

		if (s[depth].i == ch->n) {
			depth--;
			continue;
		}
		r = &t->rule[ch->first + s[depth].i++];
		if (bv_rule_value(t, r, BV_PRE, c, &at) == BV_NO)
			continue;
		if (r->ct)
			return 1;
		if ((r->target == BV_T_JUMP || r->target == BV_T_GOTO) && !t->memo[r->chain]) {
			t->memo[r->chain] = 1;
			s[++depth].chain = r->chain;
			s[depth].i = 0;
		}
	}
	return 0;
}

/* the base chains in the order a frame meets them */
static inline int bv_family(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
			    struct bv_fail *f)
{
	unsigned int i;

	for (i = 0; i < nh; i++)
		if (bv_eval(h[i].table, h[i].chain, h[i].stage, c, f))
			return 1;
	f->cand = 0;
	f->unknown = 0;
	return 0;
}

/* The smallest set of address conditions found that keeps every failing path off: 1 when the
 * class without g passes, else f is the failure no address condition covers. Each round adds a
 * condition g did not cover, so it ends. */
static inline int bv_guard_find(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
				struct bv_guard *g, struct bv_fail *f)
{
	struct bv_class gc = *c;

	memset(g, 0, sizeof(*g));
	gc.guard = g;
	while (bv_family(h, nh, &gc, f)) {
		if (f->unknown)
			return 0;
		if (f->cand == 1)
			g->src[g->nsrc++] = f->p;
		else if (f->cand == 2)
			g->dst[g->ndst++] = f->p;
		else if (f->cand == 3)
			g->local = 1;
		else
			return 0;
	}
	return 1;
}

/* the frames from port in to port out fail; with guard: whatever addresses a guard takes out */
static inline int bv_pair(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
			  unsigned int in, unsigned int out, int guard, struct bv_fail *f)
{
	struct bv_class pc = *c;
	struct bv_guard g;

	pc.pin = in;
	pc.pout = out;
	return guard ? !bv_guard_find(h, nh, &pc, &g, f) : bv_family(h, nh, &pc, f);
}

/*
 * The ports to cut so that no pair of the ports left fails, judged pair by pair (pair: nport * nport
 * bytes of scratch). The port in the most failing pairs goes first, the earlier member on a tie.
 * port_why gets the reason of each cut port ("" = kept). Returns the number of ports kept.
 */
static inline unsigned int bv_cut(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
				  int guard, unsigned char *pair, char (*port_why)[BV_WHY])
{
	unsigned int n = c->nport, left = n, i, j;
	struct bv_fail f;

	for (i = 0; i < n; i++) {
		port_why[i][0] = 0;
		for (j = 0; j < n; j++)
			pair[i * n + j] = bv_pair(h, nh, c, i, j, guard, &f);
	}
	for (;;) {
		unsigned int worst = n, most = 0, with = 0;

		for (i = 0; i < n; i++) {
			unsigned int k = 0, first = n;

			if (port_why[i][0])
				continue;
			for (j = 0; j < n; j++) {
				if (port_why[j][0] || !(pair[i * n + j] || pair[j * n + i]))
					continue;
				k += pair[i * n + j] + (j != i && pair[j * n + i]);
				if (first == n)
					first = j;
			}
			if (k > most) {
				most = k;
				worst = i;
				with = first;
			}
		}
		if (worst == n)
			return left;
		if (pair[worst * n + with])
			bv_pair(h, nh, c, worst, with, guard, &f);
		else
			bv_pair(h, nh, c, with, worst, guard, &f);
		snprintf(port_why[worst], BV_WHY, "%s", f.why);
		left--;
	}
}

/* One guard for every pair of the ports not cut: 1 when each pair passes without g. why gets
 * the first failure met. The pairs are gone over until a whole round adds nothing to g. */
static inline int bv_guard_pairs(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
				 char (*cut)[BV_WHY], struct bv_guard *g, char *why)
{
	struct bv_class pc = *c;
	struct bv_fail f;
	unsigned int i, j, added;

	memset(g, 0, sizeof(*g));
	why[0] = 0;
	pc.guard = g;
	do {
		added = 0;
		for (i = 0; i < c->nport; i++) {
			for (j = 0; j < c->nport; j++) {
				if (cut[i][0] || cut[j][0])
					continue;
				pc.pin = i;
				pc.pout = j;
				while (bv_family(h, nh, &pc, &f)) {
					if (!why[0])
						snprintf(why, BV_WHY, "%s", f.why);
					if (f.unknown)
						return 0;
					if (f.cand == 1)
						g->src[g->nsrc++] = f.p;
					else if (f.cand == 2)
						g->dst[g->ndst++] = f.p;
					else if (f.cand == 3)
						g->local = 1;
					else
						return 0;
					added++;
				}
			}
		}
	} while (added);
	return 1;
}

static inline int bv_has_physdev(const struct bv_hook *h, unsigned int nh)
{
	unsigned int i;

	for (i = 0; i < nh; i++)
		if (h[i].table->nphysdev)
			return 1;
	return 0;
}

/*
 * One bridge, one family; c covers every member port. Result, in order of preference:
 * pass; unknown (an expression not read); pass with ports cut (bv_cut, reasons in port_why);
 * filter with a guard; filter with a guard and ports cut; filter.
 */
static inline void bv_bridge(const struct bv_hook *h, unsigned int nh, const struct bv_class *c,
			     struct bv_verdict *v, char (*port_why)[BV_WHY], unsigned char *pair)
{
	int ports = bv_has_physdev(h, nh);
	char why[BV_WHY];
	struct bv_fail f;
	unsigned int i;

	memset(v, 0, sizeof(*v));
	for (i = 0; i < c->nport; i++)
		port_why[i][0] = 0;
	for (i = 0; i < nh; i++)
		if (h[i].stage == BV_PRE && nn_before_ct(&h[i].table->rs->chains[h[i].chain]))
			v->raw_ct |= bv_raw_ct(h[i].table, h[i].chain, c);
	if (!bv_family(h, nh, c, &f))
		return;
	if (f.unknown) {
		v->unknown = 1;
		snprintf(v->why, sizeof(v->why), "expr:%s", f.why);
		return;
	}
	if (ports && bv_cut(h, nh, c, 0, pair, port_why))
		return;
	snprintf(v->why, sizeof(v->why), "%s", f.why);
	v->filter = 1;
	for (i = 0; i < c->nport; i++)
		port_why[i][0] = 0;
	v->guarded = bv_guard_find(h, nh, c, &v->guard, &f);
	if (v->guarded || !ports)
		return;
	if (bv_cut(h, nh, c, 1, pair, port_why) && bv_guard_pairs(h, nh, c, port_why, &v->guard, why)) {
		/* no pair needed the guard: the plain cut picked its ports badly */
		v->filter = v->guarded = why[0] != 0;
		snprintf(v->why, sizeof(v->why), "%s", why);
		return;
	}
	for (i = 0; i < c->nport; i++)
		port_why[i][0] = 0;
}

#endif

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The nf_tables rule set of init_net as plain data. npu_nft.c fills it under commit_mutex; host
 * tests build it by hand. Values use the uapi numbering (checked in npu_nft.c). On top of the
 * expressions: which load fed each register (nn_rule_bind), the predicates on ct state and tcp
 * flags, jump targets including verdict maps, first-packet gates (nn_rule_facts). What cannot
 * be read is marked unknown; every consumer takes unknown as "acts per packet".
 */
#ifndef NPU_NFT_H
#define NPU_NFT_H

/* uapi values used here */
enum { NN_INET = 1, NN_IPV4 = 2, NN_ARP = 3, NN_NETDEV = 5, NN_BRIDGE = 7, NN_IPV6 = 10 };
enum { NN_PRE_ROUTING, NN_LOCAL_IN, NN_FORWARD, NN_LOCAL_OUT, NN_POST_ROUTING, NN_INGRESS,
	NN_EGRESS };	/* netdev egress; netdev ingress is NN_INGRESS */
enum { NN_T_FILTER, NN_T_ROUTE, NN_T_NAT };
enum { NN_DROP = 0, NN_ACCEPT = 1, NN_STOLEN = 2, NN_QUEUE = 3, NN_REPEAT = 4, NN_STOP = 5 };
enum { NN_CONTINUE = -1, NN_BREAK = -2, NN_JUMP = -3, NN_GOTO = -4, NN_RETURN = -5 };
enum { NN_CMP_EQ, NN_CMP_NEQ, NN_CMP_LT, NN_CMP_LTE, NN_CMP_GT, NN_CMP_GTE };
enum { NN_BITWISE_BOOL, NN_BITWISE_LSHIFT, NN_BITWISE_RSHIFT };
enum { NN_PL_LL, NN_PL_NETWORK, NN_PL_TRANSPORT, NN_PL_INNER, NN_PL_TUN };
#define NN_META_PROTOCOL	1
#define NN_META_MARK		3
#define NN_META_IIF		4
#define NN_META_OIF		5
#define NN_META_IIFNAME		6
#define NN_META_OIFNAME		7
#define NN_META_NFPROTO		15
#define NN_META_L4PROTO		16
#define NN_META_PRANDOM		24
#define NN_CT_STATE		0
#define NN_CT_MARK		3
#define NN_CT_ZONE		17
#define NN_CT_EVENTMASK		18
#define NN_RT_CLASSID		0
#define NN_NUMGEN_INC		0
#define NN_EXTHDR_TCP		1	/* exthdr op */
#define NN_TCPOPT_MAXSEG	2	/* RFC 9293 kind */
enum { NN_OBJ_COUNTER = 1, NN_OBJ_CT_HELPER = 3, NN_OBJ_CT_TIMEOUT = 7, NN_OBJ_CT_EXPECT = 9 };
#define NN_LOOKUP_INV		0x1
#define NN_SET_ANONYMOUS	0x1
#define NN_SET_INTERVAL		0x4
#define NN_SET_MAP		0x8
#define NN_DATA_VERDICT		0xffffff00U
#define NN_VERDICT_MASK		0xff
/* ct state bits (nft_ct.c) */
#define NN_CTS_INVALID		0x01
#define NN_CTS_ESTABLISHED	0x02
#define NN_CTS_RELATED		0x04
#define NN_CTS_NEW		0x08
#define NN_CTS_UNTRACKED	0x40
#define NN_TCP_SYN		0x02
#define NN_PRI_CONNTRACK	(-200)

#define NN_NONE		0xffffffffU
#define NN_NOREG	0xff
#define NN_DATA		16	/* bytes kept of a value, key or mask */
#define NN_REGS		20	/* 32-bit registers; 0-3 alias the verdict */
#define NN_SRCS		4

enum nn_kind {
	NN_UNKNOWN,	/* type not modelled, or its attributes did not parse */
	NN_LOAD,	/* field into dreg: payload, meta, ct, exthdr, rt, fib, socket, xfrm, numgen, hash, osf, tunnel */
	NN_IMMEDIATE,	/* constant into dreg, or a verdict (dreg 0) */
	NN_BITWISE,
	NN_BYTEORDER,
	NN_CMP,
	NN_RANGE,
	NN_LOOKUP,	/* set membership; a map also writes dreg (0 = verdict map) */
	NN_SET,		/* payload, meta, ct or exthdr set: a field from sreg */
	NN_STMT,	/* other statements: counter, limit, quota, log, queue, reject, nat, dynset, objref... */
	NN_MATCH,	/* nft_compat xt match */
	NN_TARGET,	/* nft_compat xt target */
};

struct nn_expr {
	unsigned char kind;
	unsigned char hookable;		/* ops->eval exists and nft_do_chain calls it (not an inlined fast op) */
	unsigned char dreg, sreg, sreg2;	/* 32-bit register index, NN_NOREG none */
	unsigned char len;		/* bytes loaded, compared, transformed or written */
	unsigned char key;		/* meta/ct/rt/socket/xfrm/tunnel key, fib result, exthdr type, numgen type, objref type */
	unsigned char base;		/* payload base, exthdr op, ct direction + 1 (0 none) */
	unsigned short offset;		/* payload/exthdr offset */
	unsigned char op;		/* cmp/range/bitwise/byteorder op */
	unsigned char flags;		/* lookup flags, payload set csum type, exthdr flags */
	int verdict;			/* immediate verdict code (dreg 0) */
	unsigned int chain;		/* immediate jump/goto target, NN_NONE */
	unsigned int set;		/* lookup/dynset/objref map: index in nn_ruleset.sets, NN_NONE */
	unsigned char data[NN_DATA];	/* cmp value, range from, immediate value, bitwise mask */
	unsigned char data2[NN_DATA];	/* range to, bitwise xor */
	/* nft_compat: facts the walker read from the extension data */
	signed char ctnew;		/* conntrack/state: 1 requires NEW, -1 matches exactly the non-NEW */
	unsigned char syn;		/* tcp: requires SYN */
	unsigned char rev;
	const void *info;		/* the data the extension is called with */
	unsigned int infolen;
	const void *ext;		/* struct xt_match or xt_target */
	/* data path */
	const void *dp;			/* the copy in the live rule blob: compared, never read */
	const void *eval;		/* ops->eval */
	void *owner;			/* module of ops->eval, referenced while the rule set lives */
	char name[32];			/* expression type, or the xt extension of a compat one */
	/* nn_rule_bind: where sreg came from */
	unsigned int nsrc;		/* 0 = a register read before any write in the rule */
	unsigned int src[NN_SRCS];	/* rule-relative index of the loads (concatenated key: several) */
	unsigned char mask[NN_DATA], xor[NN_DATA];	/* bitwise between src and here; identity when none */
	unsigned char xform;		/* byteorder or shift between src and here */
};

struct nn_jump {
	unsigned int chain;
	unsigned char go;		/* goto: no return to the rule's chain */
	unsigned char first;		/* verdict map element keyed by ct state without established/related */
};

struct nn_rule {
	unsigned long long handle;
	unsigned int chain;
	unsigned int expr, nexpr;	/* in nn_ruleset.exprs */
	unsigned int jump, njump;	/* in nn_ruleset.jumps */
	unsigned long long hash;	/* normalized content, anonymous sets by their elements */
	const char *comment;		/* NULL none */
	unsigned char nfproto;		/* NN_IPV4/NN_IPV6 when the table or a meta nfproto match fixes it, else 0 */
	unsigned char unknown;		/* an expression or a register source is not modelled */
	unsigned char self;		/* own interface or address match limits it to software-only devices */
	unsigned char new_only;		/* cannot match an established or related packet */
	unsigned char gate;		/* established and related packets leave the chain here, nothing else does */
	unsigned char syn_only;		/* matches TCP segments with SYN only */
	/* rule_scope.h */
	unsigned char out, first, syn;
};

struct nn_chain {
	const char *table, *name;
	unsigned char family, base, hook, type, policy;
	int priority;
	unsigned int rule, nrule;	/* in nn_ruleset.rules */
	unsigned long long id;		/* family, table and chain name */
	/* rule_scope.h */
	unsigned char out;		/* no packet of a connection the NPU may carry passes it */
	unsigned char first;		/* entered only by packets before the connection is established */
	unsigned char syn;		/* entered only by TCP SYN segments */
	unsigned char early, late;	/* reached from a base chain before / after conntrack */
	unsigned char fams;		/* NN_FAM_* of the base chains it is reached from */
	unsigned int hooks;		/* bit per hook of the base chains it is reached from */
};

#define NN_ELEM_END	0x1	/* closes the interval opened by the element before it */
#define NN_ELEM_RANGE	0x2	/* key_end holds the last key of the range */

struct nn_elem {
	unsigned char key[NN_DATA], key_end[NN_DATA], data[NN_DATA];
	unsigned char flags;
	int verdict;			/* verdict map */
	unsigned int chain;		/* verdict map jump/goto target, NN_NONE */
};

struct nn_set {
	const char *name;
	unsigned int flags, klen, dlen, dtype;
	unsigned int elem, nelem;	/* in nn_ruleset.elems, ascending by key for interval sets */
	unsigned char read;		/* elements read: anonymous sets and verdict maps */
	unsigned char partial;		/* catch-all element, key longer than NN_DATA, or more than counted */
	unsigned long long hash;	/* name, or the elements of an anonymous set */
};

struct nn_ruleset {
	struct nn_chain *chains;
	struct nn_rule *rules;
	struct nn_expr *exprs;
	struct nn_jump *jumps;
	struct nn_set *sets;
	struct nn_elem *elems;
	unsigned int nchain, nrule, nexpr, njump, nset, nelem, cjump;
	unsigned char blind;		/* an expression could not be dumped: fingerprints are not complete */
	unsigned char legacy;		/* iptables-legacy tables hold rules (ruleev): nothing here covers them */
};

/* FNV-1a */
#define NN_SEED 0xcbf29ce484222325ULL
#define NN_N(a) (sizeof(a) / sizeof((a)[0]))

static inline int nn_name_in(const char *name, const char *const *list, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (!strcmp(name, list[i]))
			return 1;
	return 0;
}

/* a host-order u32 of xt data or a register value */
static inline unsigned int nn_u32(const unsigned char *p)
{
	unsigned int v;

	memcpy(&v, p, 4);
	return v;
}

static inline unsigned long long nn_hash(unsigned long long h, const void *p, unsigned long n)
{
	const unsigned char *s = p;

	while (n--)
		h = (h ^ *s++) * 0x100000001b3ULL;
	return h;
}

static inline unsigned long long nn_hash_str(unsigned long long h, const char *s)
{
	return nn_hash(h, s, strlen(s) + 1);
}

static inline unsigned long long nn_chain_id(unsigned char family, const char *table, const char *name)
{
	return nn_hash_str(nn_hash_str(nn_hash(NN_SEED, &family, 1), table), name);
}

#define nn_rule_x(rs, r) (&(rs)->exprs[(r)->expr])

/* 32-bit registers a value of len bytes occupies */
static inline unsigned int nn_nregs(unsigned int len)
{
	return (len + 3) / 4;
}

/* ---- normalized fingerprint of a dumped expression ---- */

/*
 * The attributes ops->dump wrote, walked as netlink TLVs (4-byte header, 4-byte alignment).
 * Runtime state is left out: counter and last entirely, quota's consumed bytes, padding. A set
 * name is replaced by what set_hash returns (anonymous: its elements; named: its name), set ids
 * are dropped, nested expressions of dynset are hashed the same way.
 */
#define NN_NLA_HDRLEN	4
#define NN_NLA_TYPE(t)	((t) & 0x3fff)

struct nn_hash_env {
	unsigned long long (*set_hash)(void *ctx, const char *name, unsigned int len);
	void *ctx;
};

static inline unsigned int nn_nla_align(unsigned int n)
{
	return (n + 3) & ~3U;
}

/* the next attribute of buf, 0 at the end or on a malformed one */
static inline unsigned int nn_nla_next(const unsigned char *buf, unsigned int len, unsigned int off,
				       unsigned int *type, const unsigned char **data, unsigned int *dlen)
{
	unsigned int l;

	if (off + NN_NLA_HDRLEN > len)
		return 0;
	l = buf[off] | buf[off + 1] << 8;
	if (l < NN_NLA_HDRLEN || off + l > len)
		return 0;
	*type = NN_NLA_TYPE(buf[off + 2] | buf[off + 3] << 8);
	*data = buf + off + NN_NLA_HDRLEN;
	*dlen = l - NN_NLA_HDRLEN;
	return off + nn_nla_align(l);
}

enum { NN_H_KEEP, NN_H_SKIP, NN_H_SET, NN_H_EXPR, NN_H_EXPRS };

/* what to do with one attribute of expression type name */
static inline int nn_attr_role(const char *name, unsigned int type)
{
	if (!strcmp(name, "counter") || !strcmp(name, "last"))
		return NN_H_SKIP;
	if (!strcmp(name, "quota"))
		return type == 3 || type == 4 ? NN_H_SKIP : NN_H_KEEP;	/* PAD, CONSUMED */
	if (!strcmp(name, "limit"))
		return type == 6 ? NN_H_SKIP : NN_H_KEEP;		/* PAD */
	if (!strcmp(name, "lookup"))
		return type == 1 ? NN_H_SET : type == 4 ? NN_H_SKIP : NN_H_KEEP;	/* SET, SET_ID */
	if (!strcmp(name, "dynset"))
		return type == 1 ? NN_H_SET : type == 2 || type == 8 ? NN_H_SKIP :	/* SET_NAME, SET_ID, PAD */
		       type == 7 ? NN_H_EXPR : type == 10 ? NN_H_EXPRS : NN_H_KEEP;	/* EXPR, EXPRESSIONS */
	if (!strcmp(name, "objref"))
		return type == 4 ? NN_H_SET : type == 5 ? NN_H_SKIP : NN_H_KEEP;	/* SET_NAME, SET_ID */
	if (!strcmp(name, "numgen"))
		return type == 5 || type == 6 ? NN_H_SKIP : NN_H_KEEP;	/* obsolete SET_NAME, SET_ID */
	if (!strcmp(name, "hash"))
		return type == 8 || type == 9 ? NN_H_SKIP : NN_H_KEEP;
	return NN_H_KEEP;
}

static inline unsigned long long nn_hash_attrs(unsigned long long h, const char *name, const unsigned char *buf,
					       unsigned int len, const struct nn_hash_env *env, int depth);

/* NFTA_EXPR_NAME (1) and NFTA_EXPR_DATA (2) of a nested expression */
static inline unsigned long long nn_hash_nested(unsigned long long h, const unsigned char *buf, unsigned int len,
						const struct nn_hash_env *env, int depth)
{
	const unsigned char *d, *data = NULL;
	unsigned int off = 0, type, dlen, datalen = 0;
	char name[32] = "";

	while ((off = nn_nla_next(buf, len, off, &type, &d, &dlen))) {
		if (type == 1 && dlen && dlen < sizeof(name)) {
			memcpy(name, d, dlen);
			name[dlen - 1] = 0;
		} else if (type == 2) {
			data = d;
			datalen = dlen;
		}
	}
	h = nn_hash_str(h, name);
	return data ? nn_hash_attrs(h, name, data, datalen, env, depth + 1) : h;
}

static inline unsigned long long nn_hash_attrs(unsigned long long h, const char *name, const unsigned char *buf,
					       unsigned int len, const struct nn_hash_env *env, int depth)
{
	const unsigned char *d, *e;
	unsigned int off = 0, type, dlen, o2, t2, l2;
	unsigned long long sh;

	if (depth > 4)
		return nn_hash(h, buf, len);
	while ((off = nn_nla_next(buf, len, off, &type, &d, &dlen))) {
		switch (nn_attr_role(name, type)) {
		case NN_H_SKIP:
			continue;
		case NN_H_SET:
			sh = env->set_hash(env->ctx, (const char *)d, dlen);
			h = nn_hash(nn_hash(h, &type, sizeof(type)), &sh, sizeof(sh));
			continue;
		case NN_H_EXPR:
			h = nn_hash_nested(nn_hash(h, &type, sizeof(type)), d, dlen, env, depth);
			continue;
		case NN_H_EXPRS:
			h = nn_hash(h, &type, sizeof(type));
			for (o2 = 0; (o2 = nn_nla_next(d, dlen, o2, &t2, &e, &l2));)
				h = nn_hash_nested(h, e, l2, env, depth);
			continue;
		}
		h = nn_hash(nn_hash(h, &type, sizeof(type)), d, dlen);
	}
	return h;
}

/* ---- registers ---- */

struct nn_reg {
	unsigned int origin;		/* rule-relative load, NN_NONE unknown */
	unsigned int part;		/* which 4-byte word of that load */
	unsigned char mask[4], xor[4];
	unsigned char xform, written;
};

/* bytes a statement or predicate reads from sreg */
static inline unsigned int nn_read_len(const struct nn_ruleset *rs, const struct nn_expr *e)
{
	if (e->kind == NN_LOOKUP && e->set != NN_NONE)
		return rs->sets[e->set].klen;
	return e->len ? e->len : 4;
}

static inline unsigned int nn_write_len(const struct nn_ruleset *rs, const struct nn_expr *e)
{
	if (e->kind == NN_LOOKUP && e->set != NN_NONE)
		return rs->sets[e->set].dlen;
	return e->len ? e->len : 4;
}

static inline void nn_bind_read(const struct nn_reg *reg, struct nn_expr *e, unsigned int sreg, unsigned int len)
{
	unsigned int i, n = nn_nregs(len), b;

	e->nsrc = 0;
	e->xform = 0;
	memset(e->mask, 0xff, sizeof(e->mask));
	memset(e->xor, 0, sizeof(e->xor));
	if (sreg + n > NN_REGS)
		return;
	for (i = 0; i < n; i++) {
		const struct nn_reg *g = &reg[sreg + i];

		if (!g->written || g->origin == NN_NONE) {
			e->nsrc = 0;
			return;
		}
		if (!e->nsrc || g->origin != e->src[e->nsrc - 1] || g->part == 0) {
			if (e->nsrc == NN_SRCS) {
				e->nsrc = 0;
				return;
			}
			e->src[e->nsrc++] = g->origin;
		}
		e->xform |= g->xform;
		for (b = 0; b < 4 && i * 4 + b < NN_DATA; b++) {
			e->mask[i * 4 + b] = g->mask[b];
			e->xor[i * 4 + b] = g->xor[b];
		}
	}
}

/* what wrote each register an expression reads; a write over the verdict registers is a verdict */
static inline void nn_rule_bind(struct nn_ruleset *rs, struct nn_rule *r)
{
	struct nn_reg reg[NN_REGS];
	struct nn_expr *x = nn_rule_x(rs, r);
	unsigned int i, k, n, b;

	memset(reg, 0, sizeof(reg));
	for (i = 0; i < r->nexpr; i++) {
		struct nn_expr *e = &x[i];

		e->nsrc = 0;
		if (e->sreg != NN_NOREG)
			nn_bind_read(reg, e, e->sreg, nn_read_len(rs, e));
		if (e->dreg == NN_NOREG || e->dreg < 4)
			continue;
		n = nn_nregs(nn_write_len(rs, e));
		for (k = 0; k < n && e->dreg + k < NN_REGS; k++) {
			struct nn_reg *g = &reg[e->dreg + k];

			if (e->kind == NN_BITWISE || e->kind == NN_BYTEORDER) {
				struct nn_reg in;

				if (e->nsrc != 1) {
					*g = (struct nn_reg){ .origin = NN_NONE, .written = 1 };
					continue;
				}
				in = (struct nn_reg){ .origin = e->src[0], .part = k, .written = 1, .xform = e->xform };
				for (b = 0; b < 4; b++) {
					unsigned char m = e->mask[k * 4 + b], v = e->xor[k * 4 + b];

					if (e->kind == NN_BITWISE && e->op == NN_BITWISE_BOOL) {
						in.mask[b] = m & e->data[k * 4 + b];
						in.xor[b] = (v & e->data[k * 4 + b]) ^ e->data2[k * 4 + b];
					} else {
						in.mask[b] = m;
						in.xor[b] = v;
						in.xform = 1;
					}
				}
				*g = in;
			} else {
				*g = (struct nn_reg){ .origin = i, .part = k, .written = 1 };
				memset(g->mask, 0xff, 4);
			}
		}
	}
}

/* ---- predicates ---- */

static inline int nn_is_pred(const struct nn_expr *e)
{
	return e->kind == NN_CMP || e->kind == NN_RANGE || e->kind == NN_LOOKUP;
}

static inline int nn_key_cmp(const unsigned char *a, const unsigned char *b, unsigned int len)
{
	return memcmp(a, b, len);
}

/* 1 the key is a member, 0 not, -1 the elements are not known */
static inline int nn_set_has(const struct nn_ruleset *rs, const struct nn_set *s, const unsigned char *k)
{
	const struct nn_elem *el = &rs->elems[s->elem];
	unsigned int i, len = s->klen;
	int hit = -1;

	if (!s->read || s->partial || len > NN_DATA)
		return -1;
	if (!(s->flags & NN_SET_INTERVAL)) {
		for (i = 0; i < s->nelem; i++)
			if (!nn_key_cmp(el[i].key, k, len))
				return 1;
		return 0;
	}
	for (i = 0; i < s->nelem; i++) {
		if (el[i].flags & NN_ELEM_RANGE) {
			if (nn_key_cmp(el[i].key, k, len) <= 0 && nn_key_cmp(k, el[i].key_end, len) <= 0)
				return 1;
			continue;
		}
		if (nn_key_cmp(el[i].key, k, len) > 0)
			break;
		hit = i;
	}
	return hit >= 0 && !(el[hit].flags & NN_ELEM_END);
}

/* the element a key selects in a map, NN_NONE none or unknown */
static inline unsigned int nn_map_elem(const struct nn_ruleset *rs, const struct nn_set *s, const unsigned char *k)
{
	unsigned int i;

	if (!s->read || s->partial || s->klen > NN_DATA || (s->flags & NN_SET_INTERVAL))
		return NN_NONE;
	for (i = 0; i < s->nelem; i++)
		if (!nn_key_cmp(rs->elems[s->elem + i].key, k, s->klen))
			return s->elem + i;
	return NN_NONE;
}

/*
 * A one-source predicate on a value of its source: 1 the value satisfies it, 0 not, -1 unknown
 * (transformed, several sources, elements not read). v holds at least e's read length.
 */
static inline int nn_pred_on(const struct nn_ruleset *rs, const struct nn_expr *e, const unsigned char *v)
{
	unsigned char t[NN_DATA];
	unsigned int i, len = nn_read_len(rs, e);
	int d, r;

	if (e->nsrc != 1 || e->xform || len > NN_DATA)
		return -1;
	for (i = 0; i < len; i++)
		t[i] = (v[i] & e->mask[i]) ^ e->xor[i];
	switch (e->kind) {
	case NN_CMP:
		d = memcmp(t, e->data, len);
		switch (e->op) {
		case NN_CMP_EQ: return d == 0;
		case NN_CMP_NEQ: return d != 0;
		case NN_CMP_LT: return d < 0;
		case NN_CMP_LTE: return d <= 0;
		case NN_CMP_GT: return d > 0;
		case NN_CMP_GTE: return d >= 0;
		}
		return -1;
	case NN_RANGE:
		r = memcmp(e->data, t, len) <= 0 && memcmp(t, e->data2, len) <= 0;
		return e->op == NN_CMP_EQ ? r : !r;
	case NN_LOOKUP:
		if (e->set == NN_NONE)
			return -1;
		r = nn_set_has(rs, &rs->sets[e->set], t);
		return r < 0 ? -1 : (e->flags & NN_LOOKUP_INV) ? !r : r;
	}
	return -1;
}

static inline const struct nn_expr *nn_src(const struct nn_rule *r, const struct nn_expr *x, const struct nn_expr *e)
{
	return e->nsrc == 1 && e->src[0] < r->nexpr ? &x[e->src[0]] : NULL;
}

static inline int nn_is_load(const struct nn_expr *s, const char *name, unsigned int key)
{
	return s && s->kind == NN_LOAD && !strcmp(s->name, name) && s->key == key;
}

static inline int nn_is_payload(const struct nn_expr *s, unsigned int base, unsigned int off, unsigned int len)
{
	return s && s->kind == NN_LOAD && !strcmp(s->name, "payload") && s->base == base &&
	       s->offset == off && s->len == len;
}

/* the ct states a predicate on ct state lets through, -1 unknown */
static inline int nn_ct_set(const struct nn_ruleset *rs, const struct nn_expr *e)
{
	static const unsigned int states[] = {
		NN_CTS_INVALID, NN_CTS_ESTABLISHED, NN_CTS_RELATED, NN_CTS_NEW, NN_CTS_UNTRACKED,
	};
	unsigned char v[NN_DATA] = { 0 };
	unsigned int i, s = 0;
	int m;

	for (i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
		memcpy(v, &states[i], 4);	/* host order, as nft_ct_get_eval stores it */
		m = nn_pred_on(rs, e, v);
		if (m < 0)
			return -1;
		if (m)
			s |= states[i];
	}
	return (int)s;
}

#define NN_CTS_LIVE	(NN_CTS_ESTABLISHED | NN_CTS_RELATED)

static inline int nn_leaves(int verdict)
{
	int v = verdict >= 0 ? (verdict & NN_VERDICT_MASK) : verdict;

	return v == NN_ACCEPT || v == NN_DROP || v == NN_QUEUE || v == NN_RETURN;
}

/* every tcp flags byte the predicate lets through has SYN, and some does */
static inline int nn_syn_pred(const struct nn_ruleset *rs, const struct nn_expr *e)
{
	unsigned char v[NN_DATA] = { 0 };
	unsigned int f, any = 0;
	int m;

	for (f = 0; f < 256; f++) {
		v[0] = f;
		m = nn_pred_on(rs, e, v);
		if (m < 0 || (m && !(f & NN_TCP_SYN)))
			return 0;
		any |= m;
	}
	return any;
}

/* exactly "is TCP": meta l4proto, ip protocol or ip6 nexthdr equal to 6 */
static inline int nn_tcp_pred(const struct nn_rule *r, const struct nn_expr *x, const struct nn_expr *e)
{
	const struct nn_expr *s = nn_src(r, x, e);

	if (e->kind != NN_CMP || e->op != NN_CMP_EQ || e->len != 1 || e->data[0] != 6 || e->xform ||
	    e->mask[0] != 0xff || e->xor[0])
		return 0;
	return nn_is_load(s, "meta", NN_META_L4PROTO) ||
	       (nn_is_payload(s, NN_PL_NETWORK, 9, 1) && r->nfproto == NN_IPV4) ||
	       (nn_is_payload(s, NN_PL_NETWORK, 6, 1) && r->nfproto == NN_IPV6);
}

/* expressions that neither match nor act */
static inline int nn_passive(const struct nn_expr *e)
{
	return e->kind == NN_STMT && !strcmp(e->name, "counter");
}

/* ---- software-only devices, answered by the kernel or a test ---- */

struct nn_env {
	/* every existing device whose name starts with the len bytes is software-only (len 16: exact) */
	int (*sw_name)(void *ctx, const unsigned char *name, unsigned int len);
	int (*sw_index)(void *ctx, unsigned int ifindex);
	/* the prefix lies inside a subnet of a software-only device; len 4 or 16 */
	int (*sw_addr)(void *ctx, unsigned char family, const unsigned char *addr, const unsigned char *mask,
		       unsigned int len);
	void *ctx;
};

/* a non-inverted interface or address match that limits the rule to software-only devices */
static inline int nn_self(const struct nn_ruleset *rs, const struct nn_rule *r, const struct nn_expr *x,
			  const struct nn_expr *e, const struct nn_env *env)
{
	const struct nn_expr *s = nn_src(r, x, e);
	const struct nn_set *set;
	unsigned int i, n, alen = 0, off = 0;
	unsigned char m[NN_DATA];

	if (!s || e->xform)
		return 0;
	if (e->kind == NN_LOOKUP) {
		if (e->flags & NN_LOOKUP_INV || e->dreg != NN_NOREG || e->set == NN_NONE)
			return 0;
		set = &rs->sets[e->set];
		if (!set->read || set->partial || set->flags & NN_SET_INTERVAL || !set->nelem ||
		    !(nn_is_load(s, "meta", NN_META_IIFNAME) || nn_is_load(s, "meta", NN_META_OIFNAME)))
			return 0;
		for (i = 0; i < set->nelem; i++)
			if (!env->sw_name(env->ctx, rs->elems[set->elem + i].key, set->klen))
				return 0;
		return 1;
	}
	if (e->kind != NN_CMP || e->op != NN_CMP_EQ)
		return 0;
	for (i = 0; i < e->len; i++)
		if (e->mask[i] != 0xff || e->xor[i])
			if (!(s->kind == NN_LOAD && !strcmp(s->name, "payload")))
				return 0;
	if (nn_is_load(s, "meta", NN_META_IIFNAME) || nn_is_load(s, "meta", NN_META_OIFNAME))
		return env->sw_name(env->ctx, e->data, e->len);
	if (nn_is_load(s, "meta", NN_META_IIF) || nn_is_load(s, "meta", NN_META_OIF)) {
		memcpy(&n, e->data, 4);
		return e->len == 4 && env->sw_index(env->ctx, n);
	}
	if (r->nfproto == NN_IPV4 && (nn_is_payload(s, NN_PL_NETWORK, 12, 4) || nn_is_payload(s, NN_PL_NETWORK, 16, 4)))
		alen = 4;
	else if (r->nfproto == NN_IPV6 && (nn_is_payload(s, NN_PL_NETWORK, 8, 16) || nn_is_payload(s, NN_PL_NETWORK, 24, 16)))
		alen = 16;
	if (!alen || e->len != alen)
		return 0;
	/* a prefix: mask without xor, value inside the mask */
	for (i = 0; i < alen; i++) {
		if (e->xor[i] || (e->data[i] & ~e->mask[i]))
			return 0;
		m[i] = e->mask[i];
		off |= m[i];
	}
	return off && env->sw_addr(env->ctx, r->nfproto, e->data, m, alen);
}

/* an expression that adds jump targets, and how many it may add */
static inline unsigned int nn_jumps_of(const struct nn_ruleset *rs, const struct nn_expr *e)
{
	if (e->kind == NN_IMMEDIATE && e->dreg == 0 && e->chain != NN_NONE)
		return 1;
	if (e->kind == NN_LOOKUP && e->dreg == 0 && e->set != NN_NONE)
		return rs->sets[e->set].nelem;
	return 0;
}

/*
 * The rule's own facts. nn_rule_bind ran; rs->jumps has room for nn_jumps_of() of its expressions
 * from rs->njump on (rs->cjump is the capacity).
 */
static inline void nn_rule_facts(struct nn_ruleset *rs, struct nn_rule *r, const struct nn_env *env)
{
	const struct nn_chain *c = &rs->chains[r->chain];
	struct nn_expr *x = nn_rule_x(rs, r);
	unsigned int i, k, conds = 0, verdicts = 0, vmap = NN_NONE, ctpred = NN_NONE, notnew = 0;
	int leave = 0, tcp = 0, syn = 0, cts;

	r->unknown = r->self = r->new_only = r->gate = r->syn_only = 0;
	r->nfproto = c->family == NN_IPV4 || c->family == NN_IPV6 ? c->family : 0;
	r->jump = rs->njump;
	r->njump = 0;
	/* the family first: an address match is read with it */
	for (i = 0; i < r->nexpr; i++) {
		const struct nn_expr *s = nn_src(r, x, &x[i]);

		if (!r->nfproto && x[i].kind == NN_CMP && x[i].op == NN_CMP_EQ && x[i].len == 1 &&
		    nn_is_load(s, "meta", NN_META_NFPROTO) && x[i].mask[0] == 0xff && !x[i].xor[0] &&
		    (x[i].data[0] == NN_IPV4 || x[i].data[0] == NN_IPV6))
			r->nfproto = x[i].data[0];
	}
	for (i = 0; i < r->nexpr; i++) {
		struct nn_expr *e = &x[i];
		const struct nn_expr *s = nn_src(r, x, e);

		if (e->kind == NN_UNKNOWN || (e->sreg != NN_NOREG && !e->nsrc))
			r->unknown = 1;
		if (e->kind == NN_LOOKUP && e->set != NN_NONE && rs->sets[e->set].partial)
			r->unknown = 1;
		if (e->kind == NN_MATCH) {
			conds++;
			notnew |= e->ctnew < 0;
			r->new_only |= e->ctnew > 0;
			syn |= e->syn;
			tcp |= e->syn;
		}
		if (nn_is_pred(e)) {
			if (e->dreg != 0)
				conds++;
			if (nn_is_load(s, "ct", NN_CT_STATE) && !e->xform) {
				cts = nn_ct_set(rs, e);
				if (e->dreg == 0)
					vmap = i;
				else if (cts >= 0 && !(cts & NN_CTS_LIVE))
					r->new_only = 1;
				else if (cts >= 0 && (cts & NN_CTS_LIVE) == NN_CTS_LIVE && !(cts & NN_CTS_NEW))
					ctpred = i;
			}
			if (nn_is_payload(s, NN_PL_TRANSPORT, 13, 1) && nn_syn_pred(rs, e))
				syn = 1;
			tcp |= nn_tcp_pred(r, x, e);
			r->self |= nn_self(rs, r, x, e, env);
		}
		if (e->kind == NN_IMMEDIATE && e->dreg == 0) {
			verdicts++;
			leave = nn_leaves(e->verdict);
			if (e->chain != NN_NONE && rs->njump < rs->cjump)
				rs->jumps[rs->njump++] = (struct nn_jump){ .chain = e->chain, .go = e->verdict == NN_GOTO };
		}
		if (e->kind == NN_LOOKUP && e->dreg == 0 && e->set != NN_NONE) {
			const struct nn_set *set = &rs->sets[e->set];

			verdicts++;
			for (k = 0; k < set->nelem; k++) {
				const struct nn_elem *el = &rs->elems[set->elem + k];
				unsigned int one = 0;
				int m;

				if (el->chain == NN_NONE || rs->njump == rs->cjump)
					continue;
				/* a ct state key without established/related: only first packets take it */
				if (nn_is_load(s, "ct", NN_CT_STATE) && !e->xform && set->klen == 4) {
					memcpy(&one, el->key, 4);
					m = !(one & NN_CTS_LIVE);
				} else {
					m = 0;
				}
				rs->jumps[rs->njump++] = (struct nn_jump){ .chain = el->chain,
					.go = el->verdict == NN_GOTO, .first = m };
			}
		}
	}
	r->njump = rs->njump - r->jump;
	r->syn_only = syn && tcp;
	/* the gate: one ct state condition, a leaving verdict for established and related, none for new */
	if (vmap != NN_NONE && conds == 0 && verdicts == 1) {
		const struct nn_expr *e = &x[vmap];
		const struct nn_set *set = &rs->sets[e->set];
		unsigned char v[NN_DATA] = { 0 };
		unsigned int want[] = { NN_CTS_ESTABLISHED, NN_CTS_RELATED, NN_CTS_NEW }, el;

		r->gate = set->dtype == NN_DATA_VERDICT && !(e->flags & NN_LOOKUP_INV) && e->nsrc == 1 &&
			  !memcmp(e->mask, "\xff\xff\xff\xff", 4) && !memcmp(e->xor, "\0\0\0\0", 4);
		for (k = 0; k < 3 && r->gate; k++) {
			memcpy(v, &want[k], 4);
			el = nn_map_elem(rs, set, v);
			r->gate = k < 2 ? el != NN_NONE && nn_leaves(rs->elems[el].verdict) :
				  el == NN_NONE && set->read && !set->partial;
		}
	} else if (verdicts == 1 && leave && conds == 1 && (ctpred != NN_NONE || notnew)) {
		r->gate = 1;
	}
	for (i = 0; i < r->nexpr && r->gate; i++)
		r->gate = !(x[i].kind == NN_STMT && !nn_passive(&x[i])) && x[i].kind != NN_TARGET &&
			  x[i].kind != NN_SET && x[i].kind != NN_UNKNOWN;
}

/* where a per-packet element at index i of the rule can be observed: itself, or the closest
 * hookable expression before it (it sees a superset of the packets); NN_NONE none */
static inline unsigned int nn_probe(const struct nn_expr *x, unsigned int i)
{
	for (i++; i-- > 0;)
		if (x[i].hookable && x[i].dp)
			return i;
	return NN_NONE;
}

/* base chains of family at hook in the order they run; an inet chain runs for both IP families */
static inline unsigned int nn_base_chains(const struct nn_ruleset *rs, unsigned char family, unsigned char hook,
					  unsigned int *out, unsigned int max)
{
	unsigned int i, j, n = 0;

	for (i = 0; i < rs->nchain; i++) {
		const struct nn_chain *c = &rs->chains[i];

		if (!c->base || c->hook != hook ||
		    !(c->family == family || (c->family == NN_INET && (family == NN_IPV4 || family == NN_IPV6))))
			continue;
		if (n == max)
			return NN_NONE;
		for (j = n; j > 0 && rs->chains[out[j - 1]].priority > c->priority; j--)
			out[j] = out[j - 1];
		out[j] = i;
		n++;
	}
	return n;
}

/* ---- expressions from their dump ---- */

struct nn_names {
	unsigned int (*set)(void *ctx, const char *name, unsigned int len);	/* index in sets, NN_NONE */
	unsigned int (*chain)(void *ctx, const char *name, unsigned int len);	/* index in chains, NN_NONE */
	void *ctx;
};

static inline unsigned int nn_be(const unsigned char *d, unsigned int len)
{
	unsigned int v = 0, i;

	for (i = 0; i < len && i < 4; i++)
		v = v << 8 | d[i];
	return v;
}

/* the dumped register number as a 32-bit register index */
static inline unsigned char nn_reg(const unsigned char *d, unsigned int len)
{
	unsigned int r = nn_be(d, len);

	if (r <= 4)
		return r * 4;
	if (r >= 8 && r < 8 + 16)
		return r - 4;
	return NN_NOREG - 1;	/* not a register: binds nothing */
}

/* NFTA_DATA_VALUE into v, or NFTA_DATA_VERDICT into e */
static inline unsigned int nn_data(struct nn_expr *e, unsigned char *v, const unsigned char *buf, unsigned int len,
				   const struct nn_names *nm)
{
	const unsigned char *d, *d2;
	unsigned int off = 0, o2, type, t2, dlen, l2, n = 0;

	while ((off = nn_nla_next(buf, len, off, &type, &d, &dlen))) {
		if (type == 1) {
			n = dlen;
			memcpy(v, d, dlen < NN_DATA ? dlen : NN_DATA);
		} else if (type == 2 && e) {
			for (o2 = 0; (o2 = nn_nla_next(d, dlen, o2, &t2, &d2, &l2));) {
				if (t2 == 1 && l2 == 4)
					e->verdict = (int)nn_be(d2, 4);
				else if (t2 == 2 && l2)
					e->chain = nm->chain(nm->ctx, (const char *)d2, l2);
			}
		}
	}
	return n;
}

/* bytes a load of type and key writes when the dump does not say */
static inline unsigned int nn_load_len(const char *type, unsigned int key)
{
	if (!strcmp(type, "meta"))
		return key == 6 || key == 7 || key == 17 || key == 18 || key == 26 || key == 27 || key == 34 ? 16 :
		       key == 30 ? 8 : 4;	/* names and kinds; time */
	if (!strcmp(type, "ct"))
		return key == 8 || key == 9 || key == 13 || key == 21 || key == 22 ? 16 :
		       key == 14 || key == 15 ? 8 : 4;	/* addresses, labels; packets, bytes */
	if (!strcmp(type, "fib"))
		return key == 2 ? 16 : 4;	/* oifname */
	if (!strcmp(type, "rt"))
		return key == 2 ? 16 : 4;	/* nexthop6 */
	if (!strcmp(type, "xfrm"))
		return key == 3 || key == 4 ? 16 : 4;
	if (!strcmp(type, "socket"))
		return key == 3 ? 8 : 4;	/* cgroupv2 */
	if (!strcmp(type, "osf"))
		return 16;
	return 4;
}

/* conntrack/state and tcp facts of an xt match from its info (uapi layouts) */
static inline void nn_compat_facts(struct nn_expr *e, const unsigned char *info, unsigned int len)
{
	unsigned int s = 0, mf, inv, all = NN_CTS_INVALID | NN_CTS_LIVE | NN_CTS_NEW | NN_CTS_UNTRACKED;
	int known = 0;

	if (e->kind != NN_MATCH)
		return;
	if (!strcmp(e->name, "state") && len >= 4) {
		memcpy(&s, info, 4);
		known = 1;
	} else if (!strcmp(e->name, "conntrack") && e->rev >= 1 && e->rev <= 3 && len >= 152) {
		/* xt_conntrack_mtinfo1..3: match_flags, invert_flags at 146, state_mask at 150 */
		unsigned short f, i, m = 0;

		memcpy(&f, info + 146, 2);
		memcpy(&i, info + 148, 2);
		if (e->rev == 1)
			m = info[150];
		else
			memcpy(&m, info + 150, 2);
		mf = f;
		inv = i;
		/* state alone; SNAT/DNAT/untracked bits of conntrack are other conditions */
		if (mf == 1 && !(m & ~0x0fU)) {
			s = inv & 1 ? ~(unsigned int)m & all : m;
			known = 1;
		} else if (mf & 1 && !(inv & 1) && !(m & ~0x0fU)) {
			s = m;
			known = 2;	/* more conditions: can only narrow */
		}
	} else if (!strcmp(e->name, "tcp") && len >= 12) {
		/* xt_tcp: flg_mask 9, flg_cmp 10, invflags 11 (XT_TCP_INV_FLAGS 0x04) */
		e->syn = !(info[11] & 0x04) && info[9] & NN_TCP_SYN && info[10] & NN_TCP_SYN;
	}
	if (known && !(s & NN_CTS_LIVE))
		e->ctnew = 1;
	else if (known == 1 && (s & NN_CTS_LIVE) == NN_CTS_LIVE && !(s & NN_CTS_NEW))
		e->ctnew = -1;
}

/*
 * One expression from its type name and the attributes its ops->dump wrote. Registers, keys,
 * values and set/chain references are filled; kind stays NN_UNKNOWN when the type is not
 * modelled or an attribute it needs is missing. info of a compat expression points into buf.
 */
static inline void nn_parse(const struct nn_ruleset *rs, struct nn_expr *e, const char *type,
			    const unsigned char *buf, unsigned int len, const struct nn_names *nm)
{
	const unsigned char *d;
	/* types that load a field: dreg attribute, key attribute */
	static const struct { const char *name; unsigned char dreg, key; } loads[] = {
		{ "payload", 1, 0 }, { "meta", 1, 2 }, { "ct", 1, 2 }, { "exthdr", 1, 2 }, { "rt", 1, 2 },
		{ "fib", 1, 2 }, { "socket", 2, 1 }, { "xfrm", 1, 2 }, { "numgen", 1, 3 }, { "hash", 2, 7 },
		{ "osf", 1, 0 }, { "tunnel", 2, 1 },
	};
	/* statements: act on the packet or on state, write no register a later expression reads */
	static const char *const stmts[] = {
		"counter", "limit", "quota", "log", "queue", "reject", "nat", "masq", "redir", "tproxy", "dup",
		"fwd", "notrack", "connlimit", "last", "synproxy", "flow_offload", "dynset", "objref",
		"fullcone",
	};
	unsigned int off = 0, t, dlen, i, have = 0;

	memset(e, 0, sizeof(*e));
	e->kind = NN_UNKNOWN;
	e->dreg = e->sreg = e->sreg2 = NN_NOREG;
	e->chain = e->set = NN_NONE;
	strncpy(e->name, type, sizeof(e->name) - 1);
	if (!strcmp(type, "match") || !strcmp(type, "target")) {
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1 && dlen && dlen <= sizeof(e->name)) {
				memset(e->name, 0, sizeof(e->name));
				memcpy(e->name, d, dlen);
				e->name[sizeof(e->name) - 1] = 0;
				have |= 1;
			} else if (t == 2 && dlen == 4) {
				e->rev = nn_be(d, 4);
			} else if (t == 3) {
				e->info = d;
				e->infolen = dlen;
			}
		}
		if (have) {
			e->kind = type[0] == 'm' ? NN_MATCH : NN_TARGET;
			nn_compat_facts(e, e->info, e->infolen);
		}
		return;
	}
	for (i = 0; i < sizeof(loads) / sizeof(loads[0]); i++) {
		if (strcmp(type, loads[i].name))
			continue;
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == loads[i].dreg) {
				e->dreg = nn_reg(d, dlen);
				have = 1;
			} else if (loads[i].key && t == loads[i].key) {
				e->key = nn_be(d, dlen);
			} else if (!strcmp(type, "payload")) {
				/* BASE 2, OFFSET 3, LEN 4, SREG 5, CSUM_TYPE 6 */
				if (t == 2)
					e->base = nn_be(d, dlen);
				else if (t == 3)
					e->offset = nn_be(d, dlen);
				else if (t == 4)
					e->len = nn_be(d, dlen);
				else if (t == 5)
					e->sreg = nn_reg(d, dlen);
				else if (t == 6)
					e->flags = nn_be(d, dlen);
			} else if (!strcmp(type, "exthdr")) {
				/* OFFSET 3, LEN 4, FLAGS 5, OP 6, SREG 7 */
				if (t == 3)
					e->offset = nn_be(d, dlen);
				else if (t == 4)
					e->len = nn_be(d, dlen);
				else if (t == 5)
					e->flags = nn_be(d, dlen);
				else if (t == 6)
					e->base = nn_be(d, dlen);
				else if (t == 7)
					e->sreg = nn_reg(d, dlen);
			} else if ((!strcmp(type, "meta") && t == 3) || (!strcmp(type, "ct") && t == 4)) {
				e->sreg = nn_reg(d, dlen);
			} else if (!strcmp(type, "ct") && t == 3 && dlen == 1) {
				e->base = d[0] + 1;
			} else if (!strcmp(type, "hash") && t == 1) {
				e->sreg = nn_reg(d, dlen);	/* jhash input; its length is not followed */
			}
		}
		if (strcmp(type, "payload") && strcmp(type, "exthdr"))
			e->len = nn_load_len(type, e->key);
		if (e->sreg != NN_NOREG && e->dreg == NN_NOREG)
			e->kind = NN_SET;
		else if (have && e->dreg != NN_NOREG - 1)
			e->kind = NN_LOAD;
		return;
	}
	if (!strcmp(type, "immediate")) {
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1) {
				e->dreg = nn_reg(d, dlen);
				have |= 1;
			} else if (t == 2) {
				e->len = nn_data(e, e->data, d, dlen, nm);
				have |= 2;
			}
		}
		if (have == 3)
			e->kind = NN_IMMEDIATE;
		if (e->dreg == 0)
			e->len = 0;
		return;
	}
	if (!strcmp(type, "cmp") || !strcmp(type, "range")) {
		int r = type[0] == 'r';

		/* cmp: SREG 1, OP 2, DATA 3; range: SREG 1, OP 2, FROM 3, TO 4 */
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1) {
				e->sreg = nn_reg(d, dlen);
				have |= 1;
			} else if (t == 2) {
				e->op = nn_be(d, dlen);
			} else if (t == 3) {
				e->len = nn_data(NULL, e->data, d, dlen, nm);
				have |= 2;
			} else if (t == 4 && r) {
				nn_data(NULL, e->data2, d, dlen, nm);
			}
		}
		if (have == 3 && e->len <= NN_DATA)
			e->kind = r ? NN_RANGE : NN_CMP;
		return;
	}
	if (!strcmp(type, "bitwise")) {
		/* SREG 1, DREG 2, LEN 3, MASK 4, XOR 5, OP 6, DATA 7 */
		e->op = NN_BITWISE_BOOL;
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1)
				e->sreg = nn_reg(d, dlen);
			else if (t == 2)
				e->dreg = nn_reg(d, dlen);
			else if (t == 3)
				e->len = nn_be(d, dlen);
			else if (t == 4)
				nn_data(NULL, e->data, d, dlen, nm);
			else if (t == 5)
				nn_data(NULL, e->data2, d, dlen, nm);
			else if (t == 6)
				e->op = nn_be(d, dlen);
			else if (t == 7)
				nn_data(NULL, e->data, d, dlen, nm);
		}
		if (e->sreg != NN_NOREG && e->dreg != NN_NOREG && e->len && e->len <= NN_DATA)
			e->kind = NN_BITWISE;
		return;
	}
	if (!strcmp(type, "byteorder")) {
		/* SREG 1, DREG 2, OP 3, LEN 4, SIZE 5 */
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1)
				e->sreg = nn_reg(d, dlen);
			else if (t == 2)
				e->dreg = nn_reg(d, dlen);
			else if (t == 3)
				e->op = nn_be(d, dlen);
			else if (t == 4)
				e->len = nn_be(d, dlen);
		}
		if (e->sreg != NN_NOREG && e->dreg != NN_NOREG && e->len && e->len <= NN_DATA)
			e->kind = NN_BYTEORDER;
		return;
	}
	if (!strcmp(type, "lookup")) {
		/* SET 1, SREG 2, DREG 3, FLAGS 5 */
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (t == 1)
				e->set = nm->set(nm->ctx, (const char *)d, dlen);
			else if (t == 2)
				e->sreg = nn_reg(d, dlen);
			else if (t == 3)
				e->dreg = nn_reg(d, dlen);
			else if (t == 5)
				e->flags = nn_be(d, dlen);
		}
		if (e->set != NN_NONE && e->sreg != NN_NOREG)
			e->kind = NN_LOOKUP;
		return;
	}
	for (i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
		if (strcmp(type, stmts[i]))
			continue;
		e->kind = NN_STMT;
		while ((off = nn_nla_next(buf, len, off, &t, &d, &dlen))) {
			if (!strcmp(type, "dynset")) {
				/* SET_NAME 1, SREG_KEY 4, SREG_DATA 5 */
				if (t == 1)
					e->set = nm->set(nm->ctx, (const char *)d, dlen);
				else if (t == 4)
					e->sreg = nn_reg(d, dlen);
				else if (t == 5)
					e->sreg2 = nn_reg(d, dlen);
			} else if (!strcmp(type, "objref")) {
				/* IMM_TYPE 1, SET_SREG 3, SET_NAME 4 */
				if (t == 1)
					e->key = nn_be(d, dlen);
				else if (t == 3)
					e->sreg = nn_reg(d, dlen);
				else if (t == 4)
					e->set = nm->set(nm->ctx, (const char *)d, dlen);
			}
		}
		if (e->set != NN_NONE)
			e->len = rs->sets[e->set].klen;
		else if (e->sreg != NN_NOREG)
			e->kind = NN_UNKNOWN;	/* a set that is not there */
		return;
	}
}

/* npu_nft.c: the rule set of init_net now; an empty one without nf_tables. ERR_PTR on failure. */
struct nn_ruleset *npu_nft_walk(void);
void npu_nft_free(struct nn_ruleset *rs);

#endif

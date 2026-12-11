// SPDX-License-Identifier: GPL-2.0
/*
 * The nf_tables rule set of init_net as an nn_ruleset (npu_nft.h). Process context only: the walk
 * holds commit_mutex, so it sees one committed generation. Expressions are read through the
 * attributes their own ops->dump writes, never through nf_tables private structures; set elements
 * through set->ops->walk. Each expression also gets its copy in the live rule blob, matched by
 * rule handle, so a consumer can tell which eval call is which rule.
 *
 * nf_tables_net_id is not exported: it is looked up per walk, and nf_tables is held while it runs.
 */
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sort.h>
#include <linux/err.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/x_tables.h>
#include <net/netns/generic.h>
#include <net/netfilter/nf_tables.h>
#include "npu_core.h"
#include "npu_nft.h"
#include "rule_scope.h"

#define NN_DUMP_SIZE	(16 * 1024)
#define NN_SET_ELEMS	65536	/* elements read per set; more make it partial */

struct nn_chunk {
	struct nn_chunk *next;
	unsigned int used, size;
	char data[];
};

struct nn_kset {
	struct nn_ruleset rs;
	unsigned int cchain, crule, cexpr, cset, celem, nmod, cmod;
	struct module **mods;
	struct nn_chunk *chunks;
};

struct nn_walk {
	struct nn_kset *k;
	struct net *net;
	struct sk_buff *skb;
	const struct nft_chain **kchain;	/* the kernel chain of each chain index */
	unsigned int ckchain;
	unsigned int chain0, set0;		/* first chain and set of the table being read */
	const void *payload_fast;
};

static void *nn_alloc(struct nn_kset *k, unsigned int size)
{
	struct nn_chunk *c = k->chunks;
	void *p;

	size = ALIGN(size, sizeof(long));
	if (!c || c->size - c->used < size) {
		unsigned int n = max_t(unsigned int, size, 4 * PAGE_SIZE - sizeof(*c));

		c = kvmalloc(sizeof(*c) + n, GFP_KERNEL);
		if (!c)
			return NULL;
		c->used = 0;
		c->size = n;
		c->next = k->chunks;
		k->chunks = c;
	}
	p = c->data + c->used;
	c->used += size;
	return p;
}

static const char *nn_strdup(struct nn_kset *k, const char *s, unsigned int len)
{
	char *p = nn_alloc(k, len + 1);

	if (p) {
		memcpy(p, s, len);
		p[len] = 0;
	}
	return p;
}

/* *p holds *cap elements of size; make room for need */
static int nn_grow(void **p, unsigned int *cap, unsigned int need, size_t size)
{
	unsigned int n;
	void *q;

	if (need <= *cap)
		return 0;
	n = max(need, *cap ? *cap * 2 : 64U);
	q = kvcalloc(n, size, GFP_KERNEL);
	if (!q)
		return -ENOMEM;
	if (*p)
		memcpy(q, *p, *cap * size);
	kvfree(*p);
	*p = q;
	*cap = n;
	return 0;
}

#define NN_GROW(k, arr, cap, need) nn_grow((void **)&(k)->rs.arr, &(k)->cap, need, sizeof(*(k)->rs.arr))

static int nn_hold(struct nn_kset *k, struct module *m)
{
	if (!m)
		return 0;
	if (nn_grow((void **)&k->mods, &k->cmod, k->nmod + 1, sizeof(*k->mods)))
		return -ENOMEM;
	if (!try_module_get(m))
		return -ENOENT;
	k->mods[k->nmod++] = m;
	return 0;
}

void npu_nft_free(struct nn_ruleset *rs)
{
	struct nn_kset *k;
	struct nn_chunk *c;
	unsigned int i;

	if (IS_ERR_OR_NULL(rs))
		return;
	k = container_of(rs, struct nn_kset, rs);
	for (i = 0; i < k->nmod; i++)
		module_put(k->mods[i]);
	kvfree(k->mods);
	kvfree(rs->chains);
	kvfree(rs->rules);
	kvfree(rs->exprs);
	kvfree(rs->jumps);
	kvfree(rs->sets);
	kvfree(rs->elems);
	while ((c = k->chunks)) {
		k->chunks = c->next;
		kvfree(c);
	}
	kfree(k);
}

/* ---- names within the table being read ---- */

static unsigned int nn_find_set(void *ctx, const char *name, unsigned int len)
{
	const struct nn_walk *w = ctx;
	const struct nn_ruleset *rs = &w->k->rs;
	unsigned int i;

	len = strnlen(name, len);
	for (i = w->set0; i < rs->nset; i++)
		if (!strncmp(rs->sets[i].name, name, len) && !rs->sets[i].name[len])
			return i;
	return NN_NONE;
}

static unsigned int nn_find_chain(void *ctx, const char *name, unsigned int len)
{
	const struct nn_walk *w = ctx;
	const struct nn_ruleset *rs = &w->k->rs;
	unsigned int i;

	len = strnlen(name, len);
	for (i = w->chain0; i < rs->nchain; i++)
		if (!strncmp(rs->chains[i].name, name, len) && !rs->chains[i].name[len])
			return i;
	return NN_NONE;
}

static unsigned int nn_kchain_index(const struct nn_walk *w, const struct nft_chain *c)
{
	unsigned int i;

	for (i = w->chain0; i < w->k->rs.nchain; i++)
		if (w->kchain[i] == c)
			return i;
	return NN_NONE;
}

static unsigned long long nn_set_hash(void *ctx, const char *name, unsigned int len)
{
	unsigned int i = nn_find_set(ctx, name, len);
	const struct nn_walk *w = ctx;

	return i == NN_NONE ? nn_hash(NN_SEED, name, len) : w->k->rs.sets[i].hash;
}

/* ---- sets ---- */

struct nn_iter {
	struct nft_set_iter iter;
	struct nn_walk *w;
	struct nn_set *s;
	unsigned int max;
};

static int nn_elem(const struct nft_ctx *ctx, struct nft_set *set, const struct nft_set_iter *iter,
		   struct nft_set_elem *elem)
{
	struct nn_iter *it = container_of(iter, struct nn_iter, iter);
	const struct nft_set_ext *ext = nft_set_elem_ext(set, elem->priv);
	struct nn_ruleset *rs = &it->w->k->rs;
	struct nn_elem *el;

	if (!nft_set_elem_active(ext, iter->genmask) || nft_set_elem_expired(ext) || nft_set_elem_is_dead(ext))
		return 0;
	if (it->s->nelem == it->max) {
		it->s->partial = 1;
		return 0;
	}
	el = &rs->elems[it->s->elem + it->s->nelem++];
	memset(el, 0, sizeof(*el));
	el->chain = NN_NONE;
	memcpy(el->key, nft_set_ext_key(ext)->data, min_t(unsigned int, set->klen, NN_DATA));
	if (nft_set_ext_exists(ext, NFT_SET_EXT_KEY_END)) {
		memcpy(el->key_end, nft_set_ext_key_end(ext)->data, min_t(unsigned int, set->klen, NN_DATA));
		el->flags |= NN_ELEM_RANGE;
	}
	if (nft_set_ext_exists(ext, NFT_SET_EXT_FLAGS) && *nft_set_ext_flags(ext) & NFT_SET_ELEM_INTERVAL_END)
		el->flags |= NN_ELEM_END;
	if (nft_set_ext_exists(ext, NFT_SET_EXT_DATA)) {
		const struct nft_data *d = nft_set_ext_data(ext);

		if (set->dtype == NFT_DATA_VERDICT) {
			el->verdict = (int)d->verdict.code;
			if (d->verdict.chain)
				el->chain = nn_kchain_index(it->w, d->verdict.chain);
		} else {
			memcpy(el->data, d->data, min_t(unsigned int, set->dlen, NN_DATA));
		}
	}
	return 0;
}

static int nn_elem_cmp(const void *a, const void *b, const void *klen)
{
	const struct nn_elem *x = a, *y = b;
	int d = memcmp(x->key, y->key, *(const unsigned int *)klen);

	return d ? d : !!(y->flags & NN_ELEM_END) - !!(x->flags & NN_ELEM_END);
}

/* ascending keys: hash backends walk in the order of a per-set random seed, and the set hash
 * must not change with it. In interval sets an end goes before a start at the same key (the
 * start wins a lookup). */
static void nn_sort_elems(struct nn_elem *el, unsigned int n, unsigned int klen)
{
	sort_r(el, n, sizeof(*el), nn_elem_cmp, NULL, &klen);
}

static unsigned long long nn_elems_hash(const struct nn_ruleset *rs, const struct nn_set *s)
{
	unsigned long long h = nn_hash(NN_SEED, &s->flags, sizeof(s->flags));
	unsigned int i, kl = min_t(unsigned int, s->klen, NN_DATA), dl = min_t(unsigned int, s->dlen, NN_DATA);

	h = nn_hash(h, &s->partial, 1);
	for (i = 0; i < s->nelem; i++) {
		const struct nn_elem *el = &rs->elems[s->elem + i];

		h = nn_hash(h, el->key, kl);
		h = nn_hash(h, &el->flags, 1);
		if (el->flags & NN_ELEM_RANGE)
			h = nn_hash(h, el->key_end, kl);
		if (s->dtype == NN_DATA_VERDICT) {
			h = nn_hash(h, &el->verdict, sizeof(el->verdict));
			if (el->chain != NN_NONE)
				h = nn_hash(h, &rs->chains[el->chain].id, sizeof(rs->chains[0].id));
		} else {
			h = nn_hash(h, el->data, dl);
		}
	}
	return h;
}

static int nn_read_set(struct nn_walk *w, struct nft_table *table, struct nft_set *set)
{
	struct nn_kset *k = w->k;
	struct nn_ruleset *rs = &k->rs;
	struct nft_ctx ctx = { .net = w->net, .table = table, .family = table->family };
	struct nn_iter it = { .w = w };
	struct nn_set *s;
	unsigned int want;

	if (NN_GROW(k, sets, cset, rs->nset + 1))
		return -ENOMEM;
	s = &rs->sets[rs->nset];
	*s = (struct nn_set){ .flags = set->flags, .klen = set->klen, .dlen = set->dlen, .dtype = set->dtype,
			      .elem = rs->nelem };
	s->name = nn_strdup(k, set->name, strlen(set->name));
	if (!s->name)
		return -ENOMEM;
	rs->nset++;
	if (!nft_set_is_anonymous(set) && set->dtype != NFT_DATA_VERDICT) {
		s->hash = nn_hash_str(NN_SEED, s->name);
		return 0;
	}
	s->read = 1;
	s->partial = set->klen > NN_DATA || !list_empty(&set->catchall_list);
	want = atomic_read(&set->nelems) + 8;
	if (want > NN_SET_ELEMS) {
		want = NN_SET_ELEMS;
		s->partial = 1;
	}
	if (NN_GROW(k, elems, celem, rs->nelem + want))
		return -ENOMEM;
	s = &rs->sets[rs->nset - 1];
	it.s = s;
	it.max = want;
	it.iter.genmask = nft_genmask_cur(w->net);
	it.iter.type = NFT_ITER_READ;
	it.iter.fn = nn_elem;
	set->ops->walk(&ctx, set, &it.iter);
	if (it.iter.err)
		s->partial = 1;
	nn_sort_elems(&rs->elems[s->elem], s->nelem, min_t(unsigned int, s->klen, NN_DATA));
	rs->nelem += s->nelem;
	s->hash = nn_elems_hash(rs, s);
	return 0;
}

/* ---- rules ---- */

static const char *nn_comment(struct nn_kset *k, const struct nft_rule *rule)
{
	const struct nft_userdata *ud;
	unsigned int off = 0, len;

	if (!rule->udata)
		return NULL;
	ud = nft_userdata(rule);
	len = ud->len + 1;
	/* type 0 (NFTNL_UDATA_RULE_COMMENT), length, value */
	while (off + 2 <= len && off + 2 + ud->data[off + 1] <= len) {
		if (ud->data[off] == 0)
			return nn_strdup(k, (const char *)ud->data + off + 2,
					 strnlen((const char *)ud->data + off + 2, ud->data[off + 1]));
		off += 2 + ud->data[off + 1];
	}
	return NULL;
}

/* the copy of rule in the live blob of its chain, NULL none */
static const struct nft_rule_dp *nn_dp_rule(const struct nft_rule_blob *blob, const struct nft_rule_dp **cur,
					     u64 handle)
{
	const struct nft_rule_dp *d, *end;

	if (!blob)
		return NULL;
	end = (const void *)blob->data + blob->size;
	for (d = *cur; d && d < end && !d->is_last; d = nft_rule_next(d))
		if (d->handle == handle)
			goto found;
	for (d = (const void *)blob->data; d < end && !d->is_last; d = nft_rule_next(d))
		if (d->handle == handle)
			goto found;
	return NULL;
found:
	*cur = nft_rule_next(d);
	return d;
}

static int nn_read_expr(struct nn_walk *w, const struct nft_expr *expr, struct nn_expr *e, u64 *h)
{
	const struct nft_expr_ops *ops = expr->ops;
	const char *type = ops->type->name;
	struct nn_kset *k = w->k;
	struct nn_names nm = { .set = nn_find_set, .chain = nn_find_chain, .ctx = w };
	struct nn_hash_env env = { .set_hash = nn_set_hash, .ctx = w };
	struct sk_buff *skb = w->skb;
	int err;

	skb_trim(skb, 0);
	if (!ops->dump || ops->dump(skb, expr, false) < 0) {
		memset(e, 0, sizeof(*e));
		e->kind = NN_UNKNOWN;
		e->dreg = e->sreg = e->sreg2 = NN_NOREG;
		e->chain = e->set = NN_NONE;
		strscpy(e->name, type, sizeof(e->name));
		k->rs.blind = 1;
		*h = nn_hash_str(nn_hash_str(*h, type), "?");
	} else {
		nn_parse(&k->rs, e, type, skb->data, skb->len, &nm);
		*h = nn_hash_attrs(nn_hash_str(*h, type), type, skb->data, skb->len, &env, 0);
	}
	e->eval = ops->eval;
	e->hookable = ops->eval && ops != w->payload_fast;
	e->owner = ops->type->owner;
	err = nn_hold(k, ops->type->owner);
	if (err)
		return err;
	if (e->kind == NN_MATCH || e->kind == NN_TARGET) {
		e->ext = ops->data;
		err = nn_hold(k, e->kind == NN_MATCH ? ((const struct xt_match *)ops->data)->me :
					  ((const struct xt_target *)ops->data)->me);
		if (err)
			return err;
		if (e->infolen) {
			void *info = nn_alloc(k, e->infolen);

			if (!info)
				return -ENOMEM;
			memcpy(info, e->info, e->infolen);
			e->info = info;
		}
	}
	return 0;
}

static int nn_read_rule(struct nn_walk *w, unsigned int chain, const struct nft_rule *rule,
			const struct nft_rule_blob *blob, const struct nft_rule_dp **cur)
{
	struct nn_kset *k = w->k;
	struct nn_ruleset *rs = &k->rs;
	const struct nft_rule_dp *dr = nn_dp_rule(blob, cur, rule->handle);
	const struct nft_expr *expr, *last, *dx = NULL, *dend = NULL;
	struct nn_rule *r;
	unsigned int n = 0;
	u64 h = NN_SEED;
	int err;

	nft_rule_for_each_expr(expr, last, rule)
		n++;
	if (NN_GROW(k, rules, crule, rs->nrule + 1) || NN_GROW(k, exprs, cexpr, rs->nexpr + n))
		return -ENOMEM;
	if (dr) {
		dx = (const void *)dr->data;
		dend = (const void *)dr->data + dr->dlen;
	}
	r = &rs->rules[rs->nrule];
	*r = (struct nn_rule){ .handle = rule->handle, .chain = chain, .expr = rs->nexpr };
	nft_rule_for_each_expr(expr, last, rule) {
		struct nn_expr *e = &rs->exprs[rs->nexpr];

		err = nn_read_expr(w, expr, e, &h);
		if (err)
			return err;
		/* 6.6 copies every expression into the blob as is (no reduction) */
		if (dx && dx < dend && dx->ops == expr->ops) {
			e->dp = dx;
			dx = nft_expr_next(dx);
		} else {
			dx = NULL;
		}
		rs->nexpr++;
		r->nexpr++;
	}
	r->hash = h;
	r->comment = nn_comment(k, rule);
	rs->nrule++;
	return 0;
}

/* ---- tables ---- */

static unsigned char nn_hook(const struct nft_table *table, unsigned int hooknum)
{
	if (table->family == NFPROTO_NETDEV)
		return hooknum == NF_NETDEV_INGRESS ? NN_INGRESS : NN_EGRESS;
	return hooknum;
}

static int nn_read_table(struct nn_walk *w, struct nft_table *table)
{
	struct nn_kset *k = w->k;
	struct nn_ruleset *rs = &k->rs;
	const char *tname = nn_strdup(k, table->name, strlen(table->name));
	u8 gen = READ_ONCE(w->net->nft.gencursor);
	struct nft_chain *chain;
	struct nft_set *set;
	unsigned int i;
	int err;

	if (!tname)
		return -ENOMEM;
	w->chain0 = rs->nchain;
	w->set0 = rs->nset;
	list_for_each_entry(chain, &table->chains, list) {
		struct nn_chain *c;

		if (!nft_is_active(w->net, chain))
			continue;
		if (NN_GROW(k, chains, cchain, rs->nchain + 1) ||
		    nn_grow((void **)&w->kchain, &w->ckchain, rs->nchain + 1, sizeof(*w->kchain)))
			return -ENOMEM;
		c = &rs->chains[rs->nchain];
		*c = (struct nn_chain){ .table = tname, .family = table->family };
		c->name = nn_strdup(k, chain->name, strlen(chain->name));
		if (!c->name)
			return -ENOMEM;
		c->id = nn_chain_id(c->family, tname, c->name);
		if (nft_is_base_chain(chain)) {
			const struct nft_base_chain *b = nft_base_chain(chain);

			c->base = 1;
			c->hook = nn_hook(table, b->ops.hooknum);
			c->priority = b->ops.priority;
			c->type = b->type->type;
			c->policy = b->policy;
		}
		w->kchain[rs->nchain++] = chain;
	}
	list_for_each_entry(set, &table->sets, list) {
		if (!nft_is_active(w->net, set) || set->dead)
			continue;
		err = nn_read_set(w, table, set);
		if (err)
			return err;
	}
	for (i = w->chain0; i < rs->nchain; i++) {
		const struct nft_chain *kc = w->kchain[i];
		const struct nft_rule_blob *blob = gen ? rcu_dereference_raw(kc->blob_gen_1) :
						   rcu_dereference_raw(kc->blob_gen_0);
		const struct nft_rule_dp *cur = NULL;
		const struct nft_rule *rule;

		rs->chains[i].rule = rs->nrule;
		list_for_each_entry(rule, &kc->rules, list) {
			if (!nft_is_active(w->net, rule))
				continue;
			err = nn_read_rule(w, i, rule, blob, &cur);
			if (err)
				return err;
		}
		rs->chains[i].nrule = rs->nrule - rs->chains[i].rule;
	}
	return 0;
}

static int nn_env_name(void *ctx, const unsigned char *name, unsigned int len)
{
	return npu_sw_name(name, len);
}

static int nn_env_index(void *ctx, unsigned int ifindex)
{
	return npu_sw_index(ifindex);
}

static int nn_env_addr(void *ctx, unsigned char family, const unsigned char *addr, const unsigned char *mask,
		       unsigned int len)
{
	return npu_sw_addr(family, addr, mask, len);
}

/* per-rule facts and scope, after the walk: the rule set no longer needs nf_tables */
static int nn_resolve(struct nn_kset *k)
{
	static const struct nn_env env = { .sw_name = nn_env_name, .sw_index = nn_env_index, .sw_addr = nn_env_addr };
	struct nn_ruleset *rs = &k->rs;
	unsigned int i, j, need = 0;

	for (i = 0; i < rs->nrule; i++)
		for (j = 0; j < rs->rules[i].nexpr; j++)
			need += nn_jumps_of(rs, &rs->exprs[rs->rules[i].expr + j]);
	if (need) {
		rs->jumps = kvcalloc(need, sizeof(*rs->jumps), GFP_KERNEL);
		if (!rs->jumps)
			return -ENOMEM;
		rs->cjump = need;
	}
	rcu_read_lock();
	for (i = 0; i < rs->nrule; i++) {
		nn_rule_bind(rs, &rs->rules[i]);
		nn_rule_facts(rs, &rs->rules[i], &env);
	}
	rcu_read_unlock();
	nn_scope(rs);
	return 0;
}

struct nn_ruleset *npu_nft_walk(void)
{
	struct nn_walk w = { .net = &init_net };
	unsigned long id = npu_ksym("nf_tables:nf_tables_net_id");
	struct nftables_pernet *nft_net;
	struct module *mod = NULL;
	struct nft_table *table;
	int err = 0;

	BUILD_BUG_ON((int)NN_INET != NFPROTO_INET || (int)NN_IPV4 != NFPROTO_IPV4 || (int)NN_ARP != NFPROTO_ARP ||
		     (int)NN_NETDEV != NFPROTO_NETDEV || (int)NN_BRIDGE != NFPROTO_BRIDGE || (int)NN_IPV6 != NFPROTO_IPV6);
	BUILD_BUG_ON((int)NN_PRE_ROUTING != NF_INET_PRE_ROUTING || (int)NN_POST_ROUTING != NF_INET_POST_ROUTING ||
		     (int)NN_INGRESS != NF_INET_INGRESS);
	BUILD_BUG_ON((int)NN_T_NAT != NFT_CHAIN_T_NAT || (int)NN_JUMP != NFT_JUMP || (int)NN_GOTO != NFT_GOTO ||
		     (int)NN_RETURN != NFT_RETURN || (int)NN_CMP_GTE != NFT_CMP_GTE ||
		     (int)NN_PL_TRANSPORT != NFT_PAYLOAD_TRANSPORT_HEADER);
	BUILD_BUG_ON((int)NN_META_IIFNAME != NFT_META_IIFNAME || (int)NN_META_L4PROTO != NFT_META_L4PROTO ||
		     (int)NN_META_NFPROTO != NFT_META_NFPROTO || (int)NN_CT_STATE != NFT_CT_STATE);
	BUILD_BUG_ON((int)NN_META_MARK != NFT_META_MARK || (int)NN_META_PROTOCOL != NFT_META_PROTOCOL ||
		     (int)NN_META_PRANDOM != NFT_META_PRANDOM || (int)NN_CT_MARK != NFT_CT_MARK ||
		     (int)NN_CT_ZONE != NFT_CT_ZONE || (int)NN_CT_EVENTMASK != NFT_CT_EVENTMASK ||
		     (int)NN_RT_CLASSID != NFT_RT_CLASSID || (int)NN_NUMGEN_INC != NFT_NG_INCREMENTAL ||
		     (int)NN_EXTHDR_TCP != NFT_EXTHDR_OP_TCPOPT);
	BUILD_BUG_ON((int)NN_OBJ_COUNTER != NFT_OBJECT_COUNTER || (int)NN_OBJ_CT_HELPER != NFT_OBJECT_CT_HELPER ||
		     (int)NN_OBJ_CT_TIMEOUT != NFT_OBJECT_CT_TIMEOUT || (int)NN_OBJ_CT_EXPECT != NFT_OBJECT_CT_EXPECT);
	BUILD_BUG_ON((int)NN_SET_ANONYMOUS != NFT_SET_ANONYMOUS || (int)NN_SET_INTERVAL != NFT_SET_INTERVAL ||
		     (int)NN_SET_MAP != NFT_SET_MAP || (int)NN_DATA_VERDICT != NFT_DATA_VERDICT ||
		     (int)NN_LOOKUP_INV != NFT_LOOKUP_F_INV || (int)NN_PRI_CONNTRACK != NF_IP_PRI_CONNTRACK);
	BUILD_BUG_ON((int)NN_CTS_NEW != NF_CT_STATE_BIT(IP_CT_NEW) || (int)NN_CTS_LIVE !=
		     (NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED)) ||
		     (int)NN_CTS_UNTRACKED != NF_CT_STATE_UNTRACKED_BIT || (int)NN_CTS_INVALID != NF_CT_STATE_INVALID_BIT);

	w.k = kzalloc(sizeof(*w.k), GFP_KERNEL);
	if (!w.k)
		return ERR_PTR(-ENOMEM);
	if (id)
		mod = npu_sfos_hold_module((void *)id);
	if (!mod)
		goto done;	/* nf_tables not loaded: no rules */
	w.skb = alloc_skb(NN_DUMP_SIZE, GFP_KERNEL);
	if (!w.skb) {
		err = -ENOMEM;
		goto out;
	}
	w.payload_fast = (const void *)npu_ksym("nf_tables:nft_payload_fast_ops");
	nft_net = net_generic(&init_net, *(unsigned int *)id);
	mutex_lock(&nft_net->commit_mutex);
	list_for_each_entry(table, &nft_net->tables, list) {
		if (!nft_is_active(&init_net, table) || table->flags & NFT_TABLE_F_DORMANT)
			continue;
		err = nn_read_table(&w, table);
		if (err)
			break;
	}
	mutex_unlock(&nft_net->commit_mutex);
	if (!err)
		err = nn_resolve(w.k);
out:
	kfree_skb(w.skb);
	kvfree(w.kchain);
	module_put(mod);
	if (err) {
		npu_nft_free(&w.k->rs);
		return ERR_PTR(err);
	}
done:
	w.k->rs.legacy = npu_ruleev_legacy();
	return &w.k->rs;
}

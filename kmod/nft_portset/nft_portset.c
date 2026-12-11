// SPDX-License-Identifier: GPL-2.0
/*
 * portset: source NAT to one address and a set of ports, such as the port
 * sets of a shared MAP-E address. A new connection keeps its source port when
 * that is in the set and its tuple is free towards the destination, as
 * nf_nat_core's get_unique_tuple does for a port range; otherwise it takes a
 * port of the set whose tuple is free, probing all ranges, and is dropped
 * when the probes find none.
 */
#include <linux/module.h>
#include <linux/atomic.h>
#include <linux/mm.h>
#include <linux/jhash.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <net/netfilter/nf_tables.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_nat.h>
#include "nft_portset.h"
#include "portset_scan.h"
#include "portset_resv.h"

/* a claim only has to outlive the hook traversal up to the confirm: 4-8 ms at HZ=250 */
#define PORTSET_RESV_TTL	2
/*
 * Lifetime of a flow's last-port hint: a client reset by the peer's TIME_WAIT
 * resends at once and should get the same port again.
 */
#define PORTSET_HINT_TTL	HZ
/*
 * Probes per pass, bounded as in nf_nat_core (softirq). Sets of up to 256 ports
 * are searched in full; larger sets are sampled across all ranges.
 */
#define PORTSET_TRIES		256

struct nft_portset {
	__be32 addr;
	struct portset_ranges *ranges;
};

struct portset_try {
	struct nf_conntrack_tuple tuple;	/* outgoing tuple after translation */
	struct nf_conn *ct;
};

static atomic_t portset_next = ATOMIC_INIT(0);
static atomic64_t portset_resv[PORTSET_RESV_SLOTS];
static atomic64_t portset_hint[PORTSET_RESV_SLOTS];

/* the reply tuple after translation: protocol, peer, translated address and port */
static u32 portset_hash(const struct portset_try *p)
{
	const struct nf_conntrack_tuple *t = &p->tuple;

	return jhash_3words((__force u32)t->dst.u3.ip, (__force u32)t->src.u3.ip,
			    (u32)ntohs(t->dst.u.all) << 16 | ntohs(t->src.u.all),
			    net_hash_mix(nf_ct_net(p->ct)) ^ t->dst.protonum);
}

/* claim tag: high half from the port's hash (the slot index uses the low bits), low half the flow */
static u32 portset_tag(const struct portset_try *p, u32 hash)
{
	const struct nf_conntrack_tuple *o = &p->ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;

	return (hash & 0xffff0000) | (jhash_2words((__force u32)o->src.u3.ip, (__force u32)o->src.u.all, 0) & 0xffff) | 1;
}

/* the flow as the hint table knows it: internal address and port, protocol, mapped address */
static u32 portset_flow(const struct portset_try *p)
{
	const struct nf_conntrack_tuple *o = &p->ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;

	return jhash_3words((__force u32)o->src.u3.ip, (u32)ntohs(o->src.u.all) << 16 | o->dst.protonum,
			    (__force u32)p->tuple.src.u3.ip, net_hash_mix(nf_ct_net(p->ct)));
}

static u64 portset_claim(const struct portset_try *p, u32 *hash)
{
	*hash = portset_hash(p);
	return portset_resv_claim(portset_resv, *hash, portset_tag(p, *hash), jiffies, PORTSET_RESV_TTL);
}

static bool portset_free(unsigned int port, void *arg)
{
	struct portset_try *p = arg;
	struct nf_conntrack_tuple reply;
	u32 hash;

	p->tuple.src.u.all = htons(port);
	nf_ct_invert_tuple(&reply, &p->tuple);
	return !nf_conntrack_tuple_taken(&reply, p->ct) && portset_claim(p, &hash);
}

/*
 * Same eviction as nf_nat_core gives its last attempts (static there): a port
 * held by a source-NATed connection in TIME_WAIT or later, whose sequence
 * space the new SYN has passed, is reused instead of waiting out the 120 s.
 */
static bool portset_reclaim(unsigned int port, void *arg)
{
	struct portset_try *p = arg;
	struct nf_conntrack_tuple_hash *h;
	struct nf_conntrack_tuple reply;
	unsigned long status;
	struct nf_conn *old;
	bool ok = false;
	u32 hash;
	u64 v;

	p->tuple.src.u.all = htons(port);
	/* claimed before the eviction, so no other CPU takes the port it frees */
	v = portset_claim(p, &hash);
	if (!v)
		return false;

	nf_ct_invert_tuple(&reply, &p->tuple);
	h = nf_conntrack_find_get(nf_ct_net(p->ct), nf_ct_zone(p->ct), &reply);
	if (!h)
		return true;

	old = nf_ct_tuplehash_to_ctrack(h);
	status = READ_ONCE(old->status);
	if (NF_CT_DIRECTION(h) == IP_CT_DIR_REPLY &&
	    READ_ONCE(old->proto.tcp.state) >= TCP_CONNTRACK_TIME_WAIT &&
	    (status & (IPS_SRC_NAT | IPS_FIXED_TIMEOUT | IPS_DYING)) == IPS_SRC_NAT &&
	    (s32)(p->ct->proto.tcp.seen[0].td_end - old->proto.tcp.seen[0].td_end) > 0 &&
	    nf_ct_kill(old))
		ok = !(status & (IPS_OFFLOAD | IPS_HW_OFFLOAD));
	nf_ct_put(old);
	if (!ok)
		portset_resv_drop(portset_resv, hash, v);
	return ok;
}

static void nft_portset_eval(const struct nft_expr *expr, struct nft_regs *regs, const struct nft_pktinfo *pkt)
{
	const struct nft_portset *priv = nft_expr_priv(expr);
	struct nf_nat_range2 range = {
		.flags = NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED,
		.min_addr.ip = priv->addr,
		.max_addr.ip = priv->addr,
	};
	enum ip_conntrack_info ctinfo;
	struct portset_try p;
	unsigned int n, own;
	bool local;
	u32 flow;
	int port;

	p.ct = nf_ct_get(pkt->skb, &ctinfo);
	/* ports (ICMP: echo id) are what lets other hosts share the address */
	if (nft_pf(pkt) != NFPROTO_IPV4 ||
	    (nf_ct_protonum(p.ct) != IPPROTO_TCP && nf_ct_protonum(p.ct) != IPPROTO_UDP &&
	     nf_ct_protonum(p.ct) != IPPROTO_ICMP)) {
		regs->verdict.code = NFT_BREAK;
		return;
	}
	nf_ct_invert_tuple(&p.tuple, &p.ct->tuplehash[IP_CT_DIR_REPLY].tuple);
	local = p.tuple.src.u3.ip == priv->addr;
	own = ntohs(p.tuple.src.u.all);
	p.tuple.src.u3.ip = priv->addr;

	flow = portset_flow(&p);
	n = atomic_inc_return(&portset_next);
	port = portset_pick(priv->ranges, own, local, portset_hint_get(portset_hint, flow, jiffies),
			    n, PORTSET_TRIES, portset_free, &p);
	if (port < 0 && nf_ct_protonum(p.ct) == IPPROTO_TCP &&
	    p.ct->proto.tcp.state == TCP_CONNTRACK_SYN_SENT)
		port = portset_scan(priv->ranges, n, PORTSET_TRIES, portset_reclaim, &p);
	if (port < 0) {
		regs->verdict.code = NF_DROP;
		return;
	}
	portset_hint_set(portset_hint, flow, port, jiffies, PORTSET_HINT_TTL);

	/* a one-port range is taken as given (nf_nat_core get_unique_tuple) */
	range.min_proto.all = range.max_proto.all = htons(port);
	regs->verdict.code = nf_nat_setup_info(p.ct, &range, NF_NAT_MANIP_SRC);
}

static const struct nla_policy nft_portset_policy[NFTA_PORTSET_MAX + 1] = {
	[NFTA_PORTSET_ADDR]	= { .type = NLA_BE32 },
	[NFTA_PORTSET_PORTS]	= { .type = NLA_NESTED },
};

static const struct nla_policy nft_portset_group_policy[NFTA_PORTSET_GROUP_MAX + 1] = {
	[NFTA_PORTSET_GROUP_FIRST]	= { .type = NLA_BE16 },
	[NFTA_PORTSET_GROUP_LAST]	= { .type = NLA_BE16 },
	[NFTA_PORTSET_GROUP_STEP]	= { .type = NLA_BE16 },
	[NFTA_PORTSET_GROUP_COUNT]	= { .type = NLA_BE16 },
};

static int nft_portset_validate(const struct nft_ctx *ctx, const struct nft_expr *expr)
{
	int err;

	err = nft_chain_validate_dependency(ctx->chain, NFT_CHAIN_T_NAT);
	if (err < 0)
		return err;
	return nft_chain_validate_hooks(ctx->chain, (1 << NF_INET_POST_ROUTING) | (1 << NF_INET_LOCAL_IN));
}

/* adds the ports of the groups in @attr to the zeroed bitmap @ports */
static int nft_portset_parse(const struct nlattr *attr, u8 *ports)
{
	struct nlattr *tb[NFTA_PORTSET_GROUP_MAX + 1];
	const struct nlattr *elem;
	struct portset_group g;
	unsigned int n = 0, i;
	int rem, err;

	nla_for_each_nested(elem, attr, rem) {
		if (nla_type(elem) != NFTA_LIST_ELEM || ++n > NFT_PORTSET_GROUPS_MAX)
			return -EINVAL;
		err = nla_parse_nested(tb, NFTA_PORTSET_GROUP_MAX, elem, nft_portset_group_policy, NULL);
		if (err < 0)
			return err;
		for (i = NFTA_PORTSET_GROUP_FIRST; i <= NFTA_PORTSET_GROUP_COUNT; i++)
			if (!tb[i])
				return -EINVAL;
		g.first = ntohs(nla_get_be16(tb[NFTA_PORTSET_GROUP_FIRST]));
		g.last = ntohs(nla_get_be16(tb[NFTA_PORTSET_GROUP_LAST]));
		g.step = ntohs(nla_get_be16(tb[NFTA_PORTSET_GROUP_STEP]));
		g.count = ntohs(nla_get_be16(tb[NFTA_PORTSET_GROUP_COUNT]));
		if (!portset_group_ok(&g))
			return -EINVAL;
		portset_group_bitmap(&g, ports);
	}
	return n ? 0 : -EINVAL;
}

static int nft_portset_init(const struct nft_ctx *ctx, const struct nft_expr *expr, const struct nlattr * const tb[])
{
	struct nft_portset *priv = nft_expr_priv(expr);
	struct portset_ranges *s = NULL;
	unsigned int i, n;
	u8 *ports;
	int err;

	if (ctx->family != NFPROTO_IPV4 && ctx->family != NFPROTO_INET)
		return -EOPNOTSUPP;
	if (!tb[NFTA_PORTSET_ADDR] || !tb[NFTA_PORTSET_PORTS])
		return -EINVAL;

	ports = kzalloc(PORTSET_MAP_LEN, GFP_KERNEL);
	if (!ports)
		return -ENOMEM;
	err = nft_portset_parse(tb[NFTA_PORTSET_PORTS], ports);
	if (err)
		goto out;
	n = portset_bitmap_ranges(ports, NULL);
	err = -ENOMEM;
	s = kvmalloc(struct_size(s, range, n), GFP_KERNEL_ACCOUNT);
	if (!s)
		goto out;
	s->count = portset_bitmap_ranges(ports, s->range);
	for (s->total = 0, i = 0; i < n; i++)
		s->total += s->range[i].max - s->range[i].min + 1;
	/* interleaved groups can regroup into more than were sent, and the dump has to fit */
	err = -EINVAL;
	if (portset_groups(s, NULL) > NFT_PORTSET_GROUPS_MAX)
		goto out;
	err = nf_ct_netns_get(ctx->net, ctx->family);
	if (err)
		goto out;

	priv->addr = nla_get_be32(tb[NFTA_PORTSET_ADDR]);
	priv->ranges = s;
	s = NULL;
out:
	kvfree(s);
	kfree(ports);
	return err;
}

static void nft_portset_destroy(const struct nft_ctx *ctx, const struct nft_expr *expr)
{
	struct nft_portset *priv = nft_expr_priv(expr);

	kvfree(priv->ranges);
	nf_ct_netns_put(ctx->net, ctx->family);
}

static int nft_portset_dump(struct sk_buff *skb, const struct nft_expr *expr, bool reset)
{
	const struct nft_portset *priv = nft_expr_priv(expr);
	struct portset_group g[NFT_PORTSET_GROUPS_MAX];
	struct nlattr *list, *elem;
	unsigned int i, n;

	if (nla_put_be32(skb, NFTA_PORTSET_ADDR, priv->addr))
		return -1;
	list = nla_nest_start(skb, NFTA_PORTSET_PORTS);
	if (!list)
		return -1;
	n = portset_groups(priv->ranges, g);
	for (i = 0; i < n; i++) {
		elem = nla_nest_start(skb, NFTA_LIST_ELEM);
		if (!elem ||
		    nla_put_be16(skb, NFTA_PORTSET_GROUP_FIRST, htons(g[i].first)) ||
		    nla_put_be16(skb, NFTA_PORTSET_GROUP_LAST, htons(g[i].last)) ||
		    nla_put_be16(skb, NFTA_PORTSET_GROUP_STEP, htons(g[i].step)) ||
		    nla_put_be16(skb, NFTA_PORTSET_GROUP_COUNT, htons(g[i].count)))
			return -1;
		nla_nest_end(skb, elem);
	}
	nla_nest_end(skb, list);
	return 0;
}

static struct nft_expr_type nft_portset_type;
static const struct nft_expr_ops nft_portset_ops = {
	.type		= &nft_portset_type,
	.size		= NFT_EXPR_SIZE(sizeof(struct nft_portset)),
	.eval		= nft_portset_eval,
	.init		= nft_portset_init,
	.destroy	= nft_portset_destroy,
	.dump		= nft_portset_dump,
	.validate	= nft_portset_validate,
	.reduce		= NFT_REDUCE_READONLY,
};

static struct nft_expr_type nft_portset_type __read_mostly = {
	.name		= "portset",
	.ops		= &nft_portset_ops,
	.policy		= nft_portset_policy,
	.maxattr	= NFTA_PORTSET_MAX,
	.owner		= THIS_MODULE,
};

static int __init nft_portset_module_init(void)
{
	return nft_register_expr(&nft_portset_type);
}

static void __exit nft_portset_module_exit(void)
{
	nft_unregister_expr(&nft_portset_type);
}

module_init(nft_portset_module_init);
module_exit(nft_portset_module_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nftables: source NAT to the first free port of a port set");
MODULE_ALIAS_NFT_EXPR("portset");

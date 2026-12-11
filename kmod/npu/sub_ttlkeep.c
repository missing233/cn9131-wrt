// SPDX-License-Identifier: GPL-2.0
#define NPU_SUB ttlkeep
#include "npu_sub.h"
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/fib_rules.h>
#include <net/l3mdev.h>
#include <net/ip6_route.h>
#include <net/ip6_tunnel.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include "npu_nft.h"
#include "nft_rwsite.h"

#define TTL_ALLOC(size) kzalloc(size, GFP_ATOMIC)
#define TTL_FREE(ptr) kfree(ptr)
#include "ttlkeep_table.h"
#include "ttlkeep_outer.h"

static struct ttl_table ttl_records = { .limit = 65536 };
static DEFINE_SPINLOCK(ttl_lock);
static bool ttl_running;
static struct kprobe ttl_destroy_probe;

/* ip ttl set, ip6 hoplimit set; iptables-nft -j TTL/-j HL */
static struct rw_probes ttl_rw;
static struct rw_plan __rcu *ttl_plan;
static DEFINE_MUTEX(ttl_plan_lock);

/* a forwarded packet a rewrite hit before conntrack (raw priority, ingress): no connection to learn */
static DEFINE_PER_CPU(unsigned long, ttl_untracked_skb);

int npu_ttlkeep_word(const struct nf_conn *ct, unsigned int dir, u32 *action)
{
	unsigned long flags;
	int found = -1;

	if (dir >= IP_CT_DIR_MAX)
		return -1;
	spin_lock_irqsave(&ttl_lock, flags);
	if (ttl_running) {
		*action = ttl_lookup(&ttl_records, (unsigned long)ct, dir);
		found = !!*action;
	}
	spin_unlock_irqrestore(&ttl_lock, flags);
	return found;
}
EXPORT_SYMBOL_GPL(npu_ttlkeep_word);

int npu_ttlkeep_pinned(const struct nf_conn *ct)
{
	unsigned long flags;
	int pinned = -1;

	spin_lock_irqsave(&ttl_lock, flags);
	if (ttl_running)
		pinned = ttl_pinned(&ttl_records, (unsigned long)ct);
	spin_unlock_irqrestore(&ttl_lock, flags);
	return pinned;
}

/* every policy revision, before it is published (npu_sfos_newevent, process context) */
void npu_ttlkeep_invalidate(void)
{
	unsigned long flags;

	spin_lock_irqsave(&ttl_lock, flags);
	ttl_invalidate(&ttl_records);
	spin_unlock_irqrestore(&ttl_lock, flags);
}

static int ttl_rw_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return rw_entry(&ttl_plan, ri, regs);
}

static int ttl_rw_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct rw_call *c = (void *)ri->data;
	struct sk_buff *skb = c->skb;
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned long flags;

	if (!rw_done(c))
		return 0;
	spin_lock_irqsave(&ttl_lock, flags);
	if (!ttl_running)
		goto out;
	/* locally generated traffic (tunnel outer headers too: ip6tnl clears skb_iif) is never offloaded */
	if (skb->skb_iif && (!ct || nf_ct_is_template(ct)))
		this_cpu_write(ttl_untracked_skb, (unsigned long)skb);
	else if (ct && skb->skb_iif)
		ttl_hit(&ttl_records, (unsigned long)ct, CTINFO2DIR(ctinfo), (unsigned long)skb,
			c->hook == NF_INET_PRE_ROUTING, c->mode, c->value);
out:
	spin_unlock_irqrestore(&ttl_lock, flags);
	return 0;
}

static unsigned int ttl_enter_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	unsigned long flags;

	if (!ct || nf_ct_is_template(ct))
		return NF_ACCEPT;
	spin_lock_irqsave(&ttl_lock, flags);
	ttl_enter(&ttl_records, (unsigned long)ct, CTINFO2DIR(ctinfo), (unsigned long)skb);
	spin_unlock_irqrestore(&ttl_lock, flags);
	return NF_ACCEPT;
}

/*
 * IPv4-in-IPv6 tunnels (ip6tnl). agent.so writes the outer header of offloaded flows, with hop
 * limit 64 unless the flow's action word says otherwise. What Linux writes follows from the
 * tunnel's hop limit and the rules the outer packet passes (ttlkeep_outer.h); it is worked out per
 * tunnel in process context and cached against the tunnel parameters, the IPv6 routes and the rule
 * generation, per inner packet mark (the outer packet keeps it and the rules may route it by it),
 * of which only the bits the rules and the fwmark policy rules read (rmask) tell entries apart.
 * Until then, or when it differs between packets, flows into the tunnel stay on the host.
 */
#define TTL_TUNNELS 32	/* tunnel and inner mark pairs */
#define TTL_TUN_PENDING (-1)
#define TTL_TUN_HOST (-2)
#define TTL_TUN_GONE (-3)

struct ttl_tun_key {
	unsigned int gen;
	int sernum, link;
	u32 flags, fwmark;
	__be32 flowinfo;
	u8 proto, hop_limit, collect_md;
	struct in6_addr laddr, raddr;
};

static struct ttl_tunnel {
	int ifindex;		/* 0 = free */
	u32 mark, rmask;	/* inner packets whose mark & rmask is mark; rmask ~0 until worked out */
	int word;		/* outer word, TTL_TUN_PENDING or TTL_TUN_HOST */
	int last;		/* the word flows were last given; < 0 none (they were held) */
	struct ttl_tun_key key;
} ttl_tuns[TTL_TUNNELS];
static unsigned int ttl_gen, ttl_tun_next;
static DEFINE_MUTEX(ttl_tun_lock);	/* one update at a time, ttl_ev */
static struct ttl_ev ttl_ev;

static void ttl_tun_fn(struct work_struct *w);
static DECLARE_WORK(ttl_tun_work, ttl_tun_fn);

static bool ttl_ip6tnl(const struct net_device *dev)
{
	return dev->rtnl_link_ops && !strcmp(dev->rtnl_link_ops->kind, "ip6tnl");
}

static void ttl_tun_key(struct net_device *dev, struct ttl_tun_key *k)
{
	const struct __ip6_tnl_parm *p = &((struct ip6_tnl *)netdev_priv(dev))->parms;

	memset(k, 0, sizeof(*k));
	k->gen = READ_ONCE(ttl_gen);
	k->sernum = atomic_read(&dev_net(dev)->ipv6.fib6_sernum);
	k->link = READ_ONCE(p->link);
	k->flags = READ_ONCE(p->flags);
	k->fwmark = READ_ONCE(p->fwmark);
	k->flowinfo = READ_ONCE(p->flowinfo);
	k->proto = READ_ONCE(p->proto);
	k->hop_limit = READ_ONCE(p->hop_limit);
	k->collect_md = READ_ONCE(p->collect_md);
	k->laddr = p->laddr;
	k->raddr = p->raddr;
}

/* softirq, for a forwarded IPv4 packet into the tunnel: its outer word, < 0 = keep on the host */
static int ttl_tunnel_word(struct net_device *dev, u32 mark)
{
	struct ttl_tunnel *e = NULL, *free = NULL;
	struct ttl_tun_key k;
	unsigned long flags;
	bool queue = false, evict = false;
	unsigned int i;
	int word;

	ttl_tun_key(dev, &k);
	spin_lock_irqsave(&ttl_lock, flags);
	if (!ttl_running) {
		spin_unlock_irqrestore(&ttl_lock, flags);
		return TTL_TUN_PENDING;
	}
	for (i = 0; i < TTL_TUNNELS; i++) {
		if (ttl_tuns[i].ifindex == dev->ifindex && (mark & ttl_tuns[i].rmask) == ttl_tuns[i].mark)
			e = &ttl_tuns[i];
		else if (!ttl_tuns[i].ifindex && !free)
			free = &ttl_tuns[i];
	}
	if (!e) {
		e = free ? free : &ttl_tuns[ttl_tun_next++ % TTL_TUNNELS];
		/* flows of the tunnel pushed out keep their word: judge them again */
		evict = e->ifindex && e->last >= 0;
		*e = (struct ttl_tunnel){ .ifindex = dev->ifindex, .mark = mark, .rmask = ~0U, .word = TTL_TUN_PENDING,
					  .last = TTL_TUN_PENDING, .key = k };
		queue = true;
	} else if (memcmp(&e->key, &k, sizeof(k))) {
		e->key = k;
		e->word = TTL_TUN_PENDING;
		queue = true;
	}
	word = e->word;
	spin_unlock_irqrestore(&ttl_lock, flags);
	if (queue)
		queue_work(system_wq, &ttl_tun_work);
	if (evict)
		npu_ruleev_refresh();
	return word;
}

/* fwmark policy rules: the mark bits routing reads */
static u32 ttl_fib_mark_bits(void)
{
	u32 m = 0;
#ifdef CONFIG_IPV6_MULTIPLE_TABLES
	struct fib_rule *r;

	rcu_read_lock();
	list_for_each_entry_rcu(r, &init_net.ipv6.fib6_rules_ops->rules_list, list)
		m |= r->mark_mask;
	rcu_read_unlock();
#endif
	return m;
}

struct ttl_route {
	struct ttl_tun tun;
	struct in6_addr gw;	/* next hop of the tunnel's route */
};

/* ip6_route_me_harder for the outer packet with this mark: same device and next hop as the tunnel's
 * route; an error route (blackhole, unreachable) is a drop */
static int ttl_route_same(const struct ttl_tun *tun, unsigned int mark)
{
	const struct ttl_route *r = container_of(tun, struct ttl_route, tun);
	struct flowi6 fl6 = {
		.flowi6_l3mdev = l3mdev_master_ifindex_by_index(&init_net, tun->oif),
		.flowi6_mark = mark,
		.flowi6_uid = sock_net_uid(&init_net, NULL),
		.flowi6_proto = IPPROTO_IPIP,
	};
	struct dst_entry *dst;
	int same;

	if (!tun->out)
		return 0;
	memcpy(&fl6.daddr, tun->daddr, 16);
	memcpy(&fl6.saddr, tun->saddr, 16);
	dst = ip6_route_output(&init_net, NULL, &fl6);
	same = !dst->error && dst->dev->ifindex == tun->oif &&
	       ipv6_addr_equal(rt6_nexthop(container_of(dst, struct rt6_info, dst), &fl6.daddr), &r->gw);
	dst_release(dst);
	return same;
}

/* process context, ttl_tun_lock held; rs NULL: the rules could not be read */
static int ttl_tun_compute(int ifindex, u32 mark, struct ttl_tun_key *k, const struct nn_ruleset *rs)
{
	struct ttl_route r = { .tun = { .out = NULL, .mark = mark, .route = ttl_route_same } };
	struct ttl_tun *tun = &r.tun;
	char under[IFNAMSIZ];
	struct net_device *dev;
	struct dst_entry *dst;
	struct flowi6 fl6;
	int hl;

	dev = dev_get_by_index(&init_net, ifindex);
	if (!dev)
		return TTL_TUN_GONE;
	if (!ttl_ip6tnl(dev)) {
		dev_put(dev);
		return TTL_TUN_GONE;
	}
	ttl_tun_key(dev, k);
	if (k->collect_md || ipv6_addr_any(&k->raddr) || (k->proto && k->proto != IPPROTO_IPIP)) {
		dev_put(dev);
		return TTL_TUN_HOST;
	}
	memcpy(tun->saddr, &k->laddr, 16);
	memcpy(tun->daddr, &k->raddr, 16);
	tun->hops = k->hop_limit ? k->hop_limit : TTL_HL_INNER;
	/* the underlay as ip6_tnl_xmit finds it; per-packet fwmark or class: unknown */
	if (!(k->flags & (IP6_TNL_F_USE_ORIG_TCLASS | IP6_TNL_F_USE_ORIG_FWMARK))) {
		fl6 = ((struct ip6_tnl *)netdev_priv(dev))->fl.u.ip6;
		fl6.flowi6_proto = IPPROTO_IPIP;
		fl6.flowi6_mark = k->fwmark;
		fl6.flowlabel = ip6_make_flowinfo(ip6_tclass(k->flowinfo), fl6.flowlabel);
		dst = ip6_route_output(dev_net(dev), NULL, &fl6);
		if (!dst->error) {
			strscpy(under, dst->dev->name, sizeof(under));
			tun->out = under;
			tun->oif = dst->dev->ifindex;
			r.gw = *rt6_nexthop(container_of(dst, struct rt6_info, dst), &k->raddr);
		}
		dst_release(dst);
	}
	dev_put(dev);
	hl = ttl_outer_eval(&ttl_ev, rs, tun);
	return hl == TTL_HL_UNKNOWN ? TTL_TUN_HOST : (int)ttl_outer_word(hl);
}

/* ttl_lock held: another entry of the tunnel covers the same marks under the same parameters */
static bool ttl_tun_dup(unsigned int i, u32 mark, u32 rmask, const struct ttl_tun_key *k)
{
	unsigned int j;

	for (j = 0; j < TTL_TUNNELS; j++)
		if (j != i && ttl_tuns[j].ifindex == ttl_tuns[i].ifindex && ttl_tuns[j].rmask == rmask &&
		    ttl_tuns[j].mark == mark && ttl_tuns[j].word != TTL_TUN_PENDING && !memcmp(&ttl_tuns[j].key, k, sizeof(*k)))
			return true;
	return false;
}

/* every pending tunnel, or all of them; offloaded flows are judged again where a result moved.
 * rs NULL: read the rules now (a tunnel seen between walks). */
static void ttl_tun_update(bool all, const struct nn_ruleset *rs)
{
	struct nn_ruleset *own = NULL;
	struct ttl_tun_key k;
	unsigned long flags;
	bool refresh = false, want;
	unsigned int i;
	int ifindex, word;
	u32 mark, rmask, bits;

	mutex_lock(&ttl_tun_lock);
	for (i = 0; i < TTL_TUNNELS; i++) {
		spin_lock_irqsave(&ttl_lock, flags);
		ifindex = ttl_tuns[i].ifindex;
		mark = ttl_tuns[i].mark;
		rmask = ttl_tuns[i].rmask;
		want = ttl_running && ifindex && (all || ttl_tuns[i].word == TTL_TUN_PENDING);
		spin_unlock_irqrestore(&ttl_lock, flags);
		if (!want)
			continue;
		if (!rs && !own) {
			own = npu_nft_walk();
			if (IS_ERR(own))
				own = NULL;
			rs = own;
		}
		/* the rules read a bit the entry dropped: its flows look up a new entry */
		bits = ttl_mark_bits(rs) | ttl_fib_mark_bits();
		word = bits & ~rmask ? TTL_TUN_GONE : ttl_tun_compute(ifindex, mark, &k, rs);
		spin_lock_irqsave(&ttl_lock, flags);
		if (ttl_tuns[i].ifindex == ifindex && ttl_tuns[i].mark == mark && ttl_tuns[i].rmask == rmask) {
			if (word == TTL_TUN_GONE) {
				refresh |= ttl_tuns[i].last >= 0;
				ttl_tuns[i].ifindex = 0;
			} else if (ttl_tun_dup(i, mark & bits, bits, &k)) {
				/* the same answer: flows find the other entry */
				refresh |= ttl_tuns[i].last >= 0 && ttl_tuns[i].last != word;
				ttl_tuns[i].ifindex = 0;
			} else {
				ttl_tuns[i].mark = mark & bits;
				ttl_tuns[i].rmask = bits;
				refresh |= ttl_tuns[i].last >= 0 && ttl_tuns[i].last != word;
				ttl_tuns[i].key = k;
				ttl_tuns[i].word = ttl_tuns[i].last = word;
			}
		}
		spin_unlock_irqrestore(&ttl_lock, flags);
	}
	mutex_unlock(&ttl_tun_lock);
	npu_nft_free(own);
	if (refresh)
		npu_ruleev_refresh();
}

static void ttl_tun_fn(struct work_struct *w)
{
	ttl_tun_update(false, NULL);
}

/* Every walk, before the revision is published (ruleev): the rewrites to learn from, and the
 * tunnels seen so far worked out again, so that flows judged under the new revision find their
 * word. rs NULL (the walk failed): nothing is learned, the tunnels read the rules themselves. */
void npu_ttlkeep_rescan(const struct nn_ruleset *rs)
{
	struct rw_plan *plan;

	mutex_lock(&ttl_plan_lock);
	if (READ_ONCE(ttl_running)) {
		plan = rw_plan_build(rs, 1U << NN_RW_TTL | 1U << NN_RW_HL, false);
		rw_publish(&ttl_plan, plan, &ttl_plan_lock);
	}
	mutex_unlock(&ttl_plan_lock);
	WRITE_ONCE(ttl_gen, READ_ONCE(ttl_gen) + 1);
	ttl_tun_update(true, rs);
}

/* A packet may pass several targets; what it leaves with is the rewrite. */
static unsigned int ttl_leave_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	struct net_device *out = state->out;
	unsigned long flags;
	int changed = 0, untracked, outer = 0;

	if (!ct || nf_ct_is_template(ct) || !skb->skb_iif)
		return NF_ACCEPT;
	/* IPv4 into an IPv4-in-IPv6 tunnel: agent.so adds the outer header (IPv6 is not carried) */
	if (state->pf == NFPROTO_IPV4 && out && ttl_ip6tnl(out))
		outer = ttl_tunnel_word(out, skb->mark);
	spin_lock_irqsave(&ttl_lock, flags);
	untracked = this_cpu_read(ttl_untracked_skb) == (unsigned long)skb;
	if (untracked)
		this_cpu_write(ttl_untracked_skb, 0);
	if (ttl_running)
		changed = ttl_leave(&ttl_records, (unsigned long)ct, CTINFO2DIR(ctinfo), (unsigned long)skb,
				    untracked, out && netif_is_bridge_port(out), outer);
	spin_unlock_irqrestore(&ttl_lock, flags);
	/* set on every packet: fwdct clears DONT_OFFLOAD after in-order TCP segments */
	if (changed == TTL_PINNED && ct->ustentry &&
	    !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD))
		UST_SET_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
	if (changed == TTL_UNPINNED && ct->ustentry && npu_perpkt_pinned(ct) <= 0)
		UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
	if (changed == TTL_CHANGED)
		npu_ruleev_refresh();
	return NF_ACCEPT;
}

/* enter: first hook with a conntrack entry, before mangle (-150);
 * leave: after mangle and sfos_hooks; the vendor offload runs after the last POSTROUTING hook */
static const struct nf_hook_ops ttl_hooks[] = {
	{ .hook = ttl_enter_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_PRE_ROUTING,
	  .priority = NF_IP_PRI_CONNTRACK + 1 },
	{ .hook = ttl_enter_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_PRE_ROUTING,
	  .priority = NF_IP6_PRI_CONNTRACK + 1 },
	{ .hook = ttl_leave_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING,
	  .priority = NF_IP_PRI_LAST },
	{ .hook = ttl_leave_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING,
	  .priority = NF_IP6_PRI_LAST },
};

static int ttl_destroy_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long flags;

	/* nf_conntrack_free(struct nf_conn *ct), including unconfirmed entries */
	spin_lock_irqsave(&ttl_lock, flags);
	ttl_destroy(&ttl_records, regs->di);
	spin_unlock_irqrestore(&ttl_lock, flags);
	return 0;
}

/* npu_ruleev_refresh and the policy revision live in sp2fp/sfos_hooks */
static int ttlkeep_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

static int ttlkeep_init(void)
{
	unsigned long flags;
	int err;

	BUILD_BUG_ON((int)NN_CSUM_INET != NFT_PAYLOAD_CSUM_INET);
	memset(&ttl_destroy_probe, 0, sizeof(ttl_destroy_probe));
	ttl_destroy_probe.symbol_name = "nf_conntrack_free";
	ttl_destroy_probe.pre_handler = ttl_destroy_pre;
	err = register_kprobe(&ttl_destroy_probe);
	if (err)
		return err;
	err = rw_start(&ttl_rw, ttl_rw_entry, ttl_rw_ret);
	if (err)
		goto out_destroy;
	err = nf_register_net_hooks(&init_net, ttl_hooks, ARRAY_SIZE(ttl_hooks));
	if (err)
		goto out_rw;
	spin_lock_irqsave(&ttl_lock, flags);
	ttl_running = true;
	spin_unlock_irqrestore(&ttl_lock, flags);
	/* the NPU now applies these rewrites: perpkt stops pinning for them at the next walk, which
	 * also builds the plan (a walk runs while advances are off too) */
	npu_perpkt_offloadable(nn_rw_names[NN_RW_TTL], true);
	npu_perpkt_offloadable(nn_rw_names[NN_RW_HL], true);
	npu_ruleev_kick();
	return 0;
out_rw:
	rw_stop(&ttl_rw);
out_destroy:
	unregister_kprobe(&ttl_destroy_probe);
	return err;
}

static void ttlkeep_exit(void)
{
	unsigned long flags;

	npu_perpkt_offloadable(nn_rw_names[NN_RW_TTL], false);
	npu_perpkt_offloadable(nn_rw_names[NN_RW_HL], false);
	spin_lock_irqsave(&ttl_lock, flags);
	ttl_running = false;
	spin_unlock_irqrestore(&ttl_lock, flags);
	nf_unregister_net_hooks(&init_net, ttl_hooks, ARRAY_SIZE(ttl_hooks));
	cancel_work_sync(&ttl_tun_work);
	spin_lock_irqsave(&ttl_lock, flags);
	memset(ttl_tuns, 0, sizeof(ttl_tuns));
	spin_unlock_irqrestore(&ttl_lock, flags);
	rw_stop(&ttl_rw);
	mutex_lock(&ttl_plan_lock);
	rw_publish(&ttl_plan, NULL, &ttl_plan_lock);
	mutex_unlock(&ttl_plan_lock);
	unregister_kprobe(&ttl_destroy_probe);
	spin_lock_irqsave(&ttl_lock, flags);
	ttl_flush(&ttl_records);
	spin_unlock_irqrestore(&ttl_lock, flags);
	npu_ruleev_refresh();
}

static int ttlkeep_status(char *buf, size_t len)
{
	unsigned long flags;
	unsigned int i;
	int n;

	spin_lock_irqsave(&ttl_lock, flags);
	n = scnprintf(buf, len, "tracked=%u limit=%u full=%lu missed=%lu pins=%lu unfit=%lu refreshes=%lu holds=%lu",
		      ttl_records.count, ttl_records.limit, ttl_records.full, rw_missed(&ttl_rw),
		      ttl_records.pins, ttl_records.unfit, ttl_records.refreshes, ttl_records.holds);
	for (i = 0; i < TTL_TUNNELS; i++)
		if (ttl_tuns[i].ifindex)
			n += scnprintf(buf + n, len - n, " tunnel%d/%#x&%#x=%s", ttl_tuns[i].ifindex, ttl_tuns[i].mark,
				       ttl_tuns[i].rmask,
				       ttl_tuns[i].word == TTL_TUN_HOST ? "host" : ttl_tuns[i].word < 0 ? "pending" :
				       ttl_tuns[i].word ? "npu-outer" : "npu");
	spin_unlock_irqrestore(&ttl_lock, flags);
	return n;
}

module_init(ttlkeep_init);
module_exit(ttlkeep_exit);
MODULE_DESCRIPTION("Carry forwarded TTL/hop limit rewrites into NPU microflows");
NPU_SUBSYS_DEFINE(.precheck = ttlkeep_precheck, .status = ttlkeep_status);

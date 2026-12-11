// SPDX-License-Identifier: GPL-2.0
/* Keep a connection on the host once one of its packets reaches a rule element the NPU cannot
 * repeat (perpkt_table.h). Every walk of the rule set (ruleev, npu_nft.h) rebuilds the plan of
 * sites: a kprobe on the eval function of each observed expression, filtered by the expression's
 * address in the live rule blob, or PP_SITE_ALL for a family no expression can stand for. A
 * connection pinned at a queue is released once the rules stop queueing it (perpkt_release.h). */
#define NPU_SUB perpkt
#include "npu_sub.h"
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_queue.h>
#include <net/netfilter/nf_tables.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>

#define PP_ALLOC(size) kzalloc(size, GFP_ATOMIC)
#define PP_FREE(ptr) kfree(ptr)
#include "perpkt_table.h"

#define PP_SITE_CALL	0	/* a packet reached the expression */
#define PP_SITE_ALL	1	/* every packet of the families leaving the host */
#define PP_NAME		65	/* table and chain names shown up to 64 bytes */

struct pp_site {
	const void *dp;			/* the expression in the live rule blob; NULL for PP_SITE_ALL */
	const void *eval;
	struct module *owner;
	u64 hash;
	u8 kind;
	u8 fams;			/* NN_FAM_IPV4/IPV6 */
	u8 family;			/* nft family of the table, 0 for a global reason */
	bool early;			/* reached before conntrack */
	bool queue;			/* a queue reached with a connection: perpkt_release.h */
	char table[PP_NAME];
	char chain[PP_NAME];
	char name[PP_NAMELEN];
	unsigned long long handle;
};

struct pp_plan {
	struct rcu_head rcu;
	unsigned int n, cap;
	u64 id;				/* content of the per-packet rule set */
	int all[2];			/* first PP_SITE_ALL site per family (IPv4, IPv6), -1 none */
	struct pp_site site[];
};

struct pp_probe {
	struct list_head node;
	struct kprobe kp;
	struct module *mod;
	bool used;
};

static struct pp_table pp_records = { .limit = 65536, .gen = 1 };
static DEFINE_SPINLOCK(pp_lock);
static bool pp_running;
static struct pp_plan __rcu *pp_plan;
static LIST_HEAD(pp_probes);
static DEFINE_MUTEX(pp_scan_lock);	/* plan, probes, offloadable */
static struct kprobe pp_destroy_probe, pp_reinject_probe;
static unsigned long pp_hits, pp_unpins;
static DEFINE_PER_CPU(struct pp_early, pp_early);
static DEFINE_PER_CPU(struct pp_touch, pp_touch);

/* rewrites the NPU applies itself: dscpkeep (DSCP, TOS); room for more */
#define PP_OFFLOADABLE_MAX 8
static char pp_offloadable[PP_OFFLOADABLE_MAX][PP_NAMELEN];

/* tc actions and classifiers that can set skb mark hold their module while they exist */
static const char *const pp_tc_mark_mods[] = {
	"act_skbedit", "act_connmark", "act_ctinfo", "act_ct", "act_bpf", "cls_bpf",
};

static int pp_dp_cmp(const void *a, const void *b)
{
	const struct pp_site *x = a, *y = b;

	return x->dp < y->dp ? -1 : x->dp > y->dp;
}

static int pp_site_of(const struct pp_plan *p, const void *dp)
{
	unsigned int lo = 0, hi = p->n;

	while (lo < hi) {
		unsigned int mid = (lo + hi) / 2;

		if (p->site[mid].dp == dp)
			return mid;
		if (p->site[mid].dp < dp)
			lo = mid + 1;
		else
			hi = mid;
	}
	return -1;
}

static void pp_pin_flag(struct nf_conn *ct)
{
	if (ct->ustentry && !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD))
		UST_SET_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
}

static void pp_record(struct nf_conn *ct, enum ip_conntrack_info ctinfo, int site, bool queue)
{
	unsigned long flags;

	spin_lock_irqsave(&pp_lock, flags);
	if (pp_running) {
		if (queue)
			pp_hit_queue(&pp_records, (unsigned long)ct, CTINFO2DIR(ctinfo), site);
		else
			pp_hit(&pp_records, (unsigned long)ct, CTINFO2DIR(ctinfo), site);
		pp_hits++;
	}
	spin_unlock_irqrestore(&pp_lock, flags);
	pp_pin_flag(ct);
}

/* a packet reached the expression dp */
static void pp_reach(const struct sk_buff *skb, const void *dp)
{
	enum ip_conntrack_info ctinfo;
	const struct pp_plan *plan;
	struct nf_conn *ct;
	bool early = false, queue = false;
	int site;

	rcu_read_lock();
	plan = rcu_dereference(pp_plan);
	site = plan ? pp_site_of(plan, dp) : -1;
	if (site >= 0) {
		early = plan->site[site].early;
		queue = plan->site[site].queue;
	}
	rcu_read_unlock();
	if (site < 0)
		return;
	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || nf_ct_is_template(ct)) {
		if (early)
			pp_early_note(this_cpu_ptr(&pp_early), (unsigned long)skb, site);
		return;
	}
	if (queue)
		pp_touch_queue(this_cpu_ptr(&pp_touch), (unsigned long)skb);
	pp_record(ct, ctinfo, site, queue);
}

/* eval(const struct nft_expr *expr, struct nft_regs *regs, const struct nft_pktinfo *pkt) */
static int pp_pre(struct kprobe *kp, struct pt_regs *regs)
{
	const struct nft_pktinfo *pkt = (const void *)regs->dx;
	u8 pf = pkt->state->pf;

	/* local traffic is never offloaded; netdev hook numbers overlap the inet ones */
	if ((pf == NFPROTO_IPV4 || pf == NFPROTO_IPV6) &&
	    (pkt->state->hook == NF_INET_LOCAL_IN || pkt->state->hook == NF_INET_LOCAL_OUT))
		return 0;
	pp_reach(pkt->skb, (const void *)regs->di);
	return 0;
}

static unsigned int pp_begin_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	pp_early_begin(this_cpu_ptr(&pp_early));
	pp_touch_begin(this_cpu_ptr(&pp_touch));
	return NF_ACCEPT;
}

/* right after conntrack: the raw table hit of this packet now has its connection */
static unsigned int pp_early_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	int site = pp_early_take(this_cpu_ptr(&pp_early), (unsigned long)skb);
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;

	if (site < 0)
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &ctinfo);
	if (ct && !nf_ct_is_template(ct))
		pp_record(ct, ctinfo, site, false);
	return NF_ACCEPT;
}

/* after every table and sfos_hooks; the vendor offload runs after the last POSTROUTING hook */
static unsigned int pp_leave_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	const struct pp_plan *plan;
	struct nf_conn *ct;
	unsigned long flags;
	int r, all, touched;

	rcu_read_lock();
	plan = rcu_dereference(pp_plan);
	all = plan ? plan->all[state->pf == NFPROTO_IPV6] : -1;
	rcu_read_unlock();
	if (all < 0 && !READ_ONCE(pp_records.count))
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || nf_ct_is_template(ct) || !ct->ustentry)
		return NF_ACCEPT;
	if (all >= 0)
		pp_record(ct, ctinfo, all, false);
	touched = pp_touch_take(this_cpu_ptr(&pp_touch), (unsigned long)skb);
	spin_lock_irqsave(&pp_lock, flags);
	r = pp_leave(&pp_records, (unsigned long)ct, CTINFO2DIR(ctinfo), touched);
	if (r == PP_UNPIN)
		pp_unpins++;
	spin_unlock_irqrestore(&pp_lock, flags);
	/* fwdct leaves a pinned flag alone, so the flag may be cleared here unless ttlkeep holds it too */
	if (r == PP_UNPIN && npu_ttlkeep_pinned(ct) <= 0)
		UST_CLEAR_FLAG_ATOMIC(ct, UST_FLAG_DONT_OFFLOAD);
	else if (r == PP_KEEP)
		pp_pin_flag(ct);
	return NF_ACCEPT;
}

static const struct nf_hook_ops pp_hooks[] = {
	{ .hook = pp_begin_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_PRE_ROUTING, .priority = NF_IP_PRI_FIRST },
	{ .hook = pp_begin_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_PRE_ROUTING, .priority = NF_IP6_PRI_FIRST },
	{ .hook = pp_early_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_PRE_ROUTING, .priority = NF_IP_PRI_CONNTRACK + 1 },
	{ .hook = pp_early_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_PRE_ROUTING, .priority = NF_IP6_PRI_CONNTRACK + 1 },
	{ .hook = pp_leave_hook, .pf = NFPROTO_IPV4, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP_PRI_LAST },
	{ .hook = pp_leave_hook, .pf = NFPROTO_IPV6, .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_LAST },
};

int npu_perpkt_pinned(const struct nf_conn *ct)
{
	unsigned long flags;
	int pinned = -1;

	spin_lock_irqsave(&pp_lock, flags);
	if (pp_running)
		pinned = pp_pinned(&pp_records, (unsigned long)ct);
	spin_unlock_irqrestore(&pp_lock, flags);
	return pinned;
}

/* nf_conntrack_free(struct nf_conn *ct), unconfirmed entries included */
static int pp_destroy_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long flags;

	spin_lock_irqsave(&pp_lock, flags);
	pp_destroy(&pp_records, regs->di);
	spin_unlock_irqrestore(&pp_lock, flags);
	return 0;
}

/* nf_reinject(struct nf_queue_entry *entry, unsigned int verdict): the packet goes on */
static int pp_reinject_pre(struct kprobe *kp, struct pt_regs *regs)
{
	const struct nf_queue_entry *entry = (const void *)regs->di;
	unsigned int verdict = regs->si;
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	unsigned long flags;

	if (verdict != NF_ACCEPT && verdict != NF_REPEAT && verdict != NF_STOP)
		return 0;
	ct = nf_ct_get(entry->skb, &ctinfo);
	if (!ct || nf_ct_is_template(ct))
		return 0;
	spin_lock_irqsave(&pp_lock, flags);
	pp_back(&pp_records, (unsigned long)ct, CTINFO2DIR(ctinfo));
	spin_unlock_irqrestore(&pp_lock, flags);
	return 0;
}

/* ---------------- plan ---------------- */

static struct pp_probe *pp_probe_find(const void *fn)
{
	struct pp_probe *p;

	list_for_each_entry(p, &pp_probes, node)
		if (p->kp.addr == fn)
			return p;
	return NULL;
}

/* one probe per eval function; the module is held while the rule set holds it (npu_nft.h) */
static int pp_arm(const struct pp_site *s)
{
	struct pp_probe *p;
	int err;

	if (s->kind == PP_SITE_ALL)	/* observed where packets leave */
		return 0;
	p = pp_probe_find(s->eval);
	if (p) {
		p->used = true;
		return 0;
	}
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	/* a probe on module text is disarmed for good once the module unloads: hold it */
	__module_get(s->owner);
	p->mod = s->owner;
	p->used = true;
	p->kp.addr = (kprobe_opcode_t *)s->eval;
	p->kp.pre_handler = pp_pre;
	err = register_kprobe(&p->kp);
	if (err) {
		module_put(p->mod);
		kfree(p);
		return err;
	}
	list_add(&p->node, &pp_probes);
	return 0;
}

static void pp_disarm(struct pp_probe *p)
{
	unregister_kprobe(&p->kp);
	module_put(p->mod);
	list_del(&p->node);
	kfree(p);
}

struct pp_fill {
	const struct nn_ruleset *rs;
	struct pp_plan *plan;
};

static void pp_add(void *arg, const struct pp_found *f)
{
	struct pp_fill *fl = arg;
	struct pp_site *s = &fl->plan->site[fl->plan->n];
	const struct nn_rule *r;
	const struct nn_chain *c;
	const struct nn_expr *x;

	if (fl->plan->n == fl->plan->cap)
		return;
	fl->plan->n++;
	s->fams = f->fams;
	s->kind = f->probe == NN_NONE ? PP_SITE_ALL : PP_SITE_CALL;
	snprintf(s->name, sizeof(s->name), "%s%s", s->kind == PP_SITE_ALL ? "all:" : "", f->name);
	if (f->rule == NN_NONE) {
		strscpy(s->table, "*", sizeof(s->table));
		strscpy(s->chain, "*", sizeof(s->chain));
		s->hash = nn_hash_str(NN_SEED, f->name);
	} else {
		r = &fl->rs->rules[f->rule];
		c = &fl->rs->chains[r->chain];
		x = nn_rule_x(fl->rs, r);
		strscpy(s->table, c->table, sizeof(s->table));
		strscpy(s->chain, c->name, sizeof(s->chain));
		s->family = c->family;
		s->handle = r->handle;
		s->early = f->early;
		s->queue = f->queue;
		s->hash = nn_hash(nn_hash(nn_hash(r->hash, &c->id, sizeof(c->id)), &f->elem, sizeof(f->elem)),
				  &s->kind, 1);
		if (s->kind == PP_SITE_CALL) {
			s->dp = x[f->probe].dp;
			s->eval = x[f->probe].eval;
			s->owner = x[f->probe].owner;
		}
	}
	s->hash = nn_hash(s->hash, &s->fams, 1);
}

/* a site whose probe failed: unobserved, its connections would be offloaded; keep the families */
static void pp_site_all(struct pp_site *s)
{
	char name[PP_NAMELEN];

	strscpy(name, s->name, sizeof(name));
	snprintf(s->name, sizeof(s->name), "all:%s", name);
	s->kind = PP_SITE_ALL;
	s->dp = NULL;
	s->hash = nn_hash(s->hash, &s->kind, 1);
}

static u64 pp_plan_id(const struct pp_plan *p)
{
	u64 h = NN_SEED;
	unsigned int i;

	for (i = 0; i < p->n; i++)
		h = nn_hash(h, &p->site[i].hash, sizeof(p->site[i].hash));
	return h;
}

static void pp_rescan_locked(const struct nn_ruleset *rs)
{
	struct pp_ctx ctx = { .learned = pp_offloadable, .nlearned = PP_OFFLOADABLE_MAX };
	struct pp_fill fl = { .rs = rs };
	struct pp_plan *plan, *old;
	struct pp_probe *p, *tmp;
	unsigned int i, af, cap = rs ? rs->nrule + 1 : 1;
	unsigned long flags;
	int err = 0, e;

	for (i = 0; i < ARRAY_SIZE(pp_tc_mark_mods); i++)
		ctx.tc_mark |= npu_sfos_module_used(pp_tc_mark_mods[i]) > 0;
	plan = kvzalloc(struct_size(plan, site, cap), GFP_KERNEL);
	if (!plan) {
		pr_warn("perpkt: rescan: no memory for %u sites\n", cap);
		return;
	}
	plan->cap = cap;
	fl.plan = plan;
	pp_scan(rs, &ctx, pp_add, &fl);
	list_for_each_entry(p, &pp_probes, node)
		p->used = false;
	for (i = 0; i < plan->n; i++) {
		e = pp_arm(&plan->site[i]);
		if (e) {
			pp_site_all(&plan->site[i]);
			err = e;
		}
	}
	sort(plan->site, plan->n, sizeof(plan->site[0]), pp_dp_cmp, NULL);
	plan->id = pp_plan_id(plan);
	plan->all[0] = plan->all[1] = -1;
	for (i = plan->n; i-- > 0;)
		for (af = 0; af < 2; af++)
			if (plan->site[i].kind == PP_SITE_ALL && plan->site[i].fams & (af ? NN_FAM_IPV6 : NN_FAM_IPV4))
				plan->all[af] = i;
	old = rcu_replace_pointer(pp_plan, plan, lockdep_is_held(&pp_scan_lock));
	list_for_each_entry_safe(p, tmp, &pp_probes, node)
		if (!p->used)
			pp_disarm(p);
	if (!old || old->id != plan->id) {
		spin_lock_irqsave(&pp_lock, flags);
		pp_new_gen(&pp_records);
		spin_unlock_irqrestore(&pp_lock, flags);
	}
	if (err)
		pr_err("perpkt: probe failed (%d), its families stay on the host\n", err);
	if (old)
		kvfree_rcu(old, rcu);
}

/* every walk, from ruleev's work, before the revision advances */
void npu_perpkt_rescan(const struct nn_ruleset *rs)
{
	mutex_lock(&pp_scan_lock);
	if (READ_ONCE(pp_running))
		pp_rescan_locked(rs);
	mutex_unlock(&pp_scan_lock);
}

/* a subsystem that makes the NPU apply this target itself (dscpkeep: DSCP, TOS) */
void npu_perpkt_offloadable(const char *target, bool on)
{
	unsigned int i, slot = PP_OFFLOADABLE_MAX;

	mutex_lock(&pp_scan_lock);
	for (i = 0; i < PP_OFFLOADABLE_MAX; i++) {
		if (!strcmp(pp_offloadable[i], target)) {
			slot = i;
			break;
		}
		if (!pp_offloadable[i][0] && slot == PP_OFFLOADABLE_MAX)
			slot = i;
	}
	if (slot < PP_OFFLOADABLE_MAX) {
		if (on)
			strscpy(pp_offloadable[slot], target, sizeof(pp_offloadable[slot]));
		else
			pp_offloadable[slot][0] = 0;
	} else {
		pr_err("perpkt: no room for offloadable target %s\n", target);
	}
	mutex_unlock(&pp_scan_lock);
	npu_ruleev_refresh();	/* the next walk applies it */
}

static const char *pp_family(const struct pp_site *s)
{
	switch (s->family) {
	case NFPROTO_INET:
		return "inet";
	case NFPROTO_IPV4:
		return "ip";
	case NFPROTO_IPV6:
		return "ip6";
	case NFPROTO_NETDEV:
		return "netdev";
	case NFPROTO_BRIDGE:
		return "bridge";
	}
	return s->fams == NN_FAM_IPV4 ? "ip" : s->fams == NN_FAM_IPV6 ? "ip6" : "inet";
}

/* one line per site: <family> <table> <chain> <rule handle> <element> <pinned connections> */
static int pp_proc_show(struct seq_file *m, void *v)
{
	const struct pp_plan *plan;
	unsigned int *pins = NULL, i;
	unsigned long flags;

	mutex_lock(&pp_scan_lock);
	plan = rcu_dereference_protected(pp_plan, lockdep_is_held(&pp_scan_lock));
	if (plan && plan->n)
		pins = kvcalloc(plan->n, sizeof(*pins), GFP_KERNEL);
	if (pins) {
		spin_lock_irqsave(&pp_lock, flags);
		pp_count(&pp_records, pins, plan->n);
		spin_unlock_irqrestore(&pp_lock, flags);
		for (i = 0; i < plan->n; i++) {
			const struct pp_site *s = &plan->site[i];

			seq_printf(m, "%s %s %s %llu %s %u\n", pp_family(s), s->table, s->chain, s->handle,
				   s->name, pins[i]);
		}
	}
	mutex_unlock(&pp_scan_lock);
	kvfree(pins);
	return 0;
}

static int perpkt_init(void)
{
	unsigned long flags;
	int err;

	memset(&pp_destroy_probe, 0, sizeof(pp_destroy_probe));
	pp_destroy_probe.symbol_name = "nf_conntrack_free";
	pp_destroy_probe.pre_handler = pp_destroy_pre;
	err = register_kprobe(&pp_destroy_probe);
	if (err)
		return err;
	memset(&pp_reinject_probe, 0, sizeof(pp_reinject_probe));
	pp_reinject_probe.symbol_name = "nf_reinject";
	pp_reinject_probe.pre_handler = pp_reinject_pre;
	err = register_kprobe(&pp_reinject_probe);
	if (err)
		goto out_destroy;
	err = nf_register_net_hooks(&init_net, pp_hooks, ARRAY_SIZE(pp_hooks));
	if (err)
		goto out_reinject;
	if (!proc_create_single("perpkt", 0444, npu_proc_dir, pp_proc_show)) {
		err = -ENOMEM;
		goto out_hooks;
	}
	spin_lock_irqsave(&pp_lock, flags);
	pp_running = true;
	spin_unlock_irqrestore(&pp_lock, flags);
	npu_perpkt_rescan(NULL);	/* nothing known until ruleev's next walk */
	/* offloaded connections come back once and meet the probes */
	npu_ruleev_refresh();
	return 0;
out_hooks:
	nf_unregister_net_hooks(&init_net, pp_hooks, ARRAY_SIZE(pp_hooks));
out_reinject:
	unregister_kprobe(&pp_reinject_probe);
out_destroy:
	unregister_kprobe(&pp_destroy_probe);
	return err;
}

/* pinned connections keep DONT_OFFLOAD; TCP ones are released by fwdct */
static void perpkt_exit(void)
{
	struct pp_plan *plan;
	unsigned long flags;

	remove_proc_entry("perpkt", npu_proc_dir);
	mutex_lock(&pp_scan_lock);
	spin_lock_irqsave(&pp_lock, flags);
	pp_running = false;
	spin_unlock_irqrestore(&pp_lock, flags);
	plan = rcu_replace_pointer(pp_plan, NULL, lockdep_is_held(&pp_scan_lock));
	mutex_unlock(&pp_scan_lock);
	nf_unregister_net_hooks(&init_net, pp_hooks, ARRAY_SIZE(pp_hooks));
	while (!list_empty(&pp_probes))
		pp_disarm(list_first_entry(&pp_probes, struct pp_probe, node));
	unregister_kprobe(&pp_reinject_probe);
	unregister_kprobe(&pp_destroy_probe);
	synchronize_rcu();
	kvfree(plan);
	spin_lock_irqsave(&pp_lock, flags);
	pp_flush(&pp_records);
	spin_unlock_irqrestore(&pp_lock, flags);
}

static int perpkt_status(char *buf, size_t len)
{
	const struct pp_plan *plan;
	unsigned int sites;
	unsigned long flags;
	int n;

	mutex_lock(&pp_scan_lock);
	plan = rcu_dereference_protected(pp_plan, lockdep_is_held(&pp_scan_lock));
	sites = plan ? plan->n : 0;
	mutex_unlock(&pp_scan_lock);
	spin_lock_irqsave(&pp_lock, flags);
	n = scnprintf(buf, len, "sites=%u tracked=%u limit=%u full=%lu pins=%lu hits=%lu unpins=%lu gen=%u",
		      sites, pp_records.count, pp_records.limit, pp_records.full, pp_records.pins,
		      pp_hits, pp_unpins, pp_records.gen);
	spin_unlock_irqrestore(&pp_lock, flags);
	return n;
}

/* the revision that sends offloaded connections back lives in sp2fp/sfos_hooks */
static int perpkt_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

module_init(perpkt_init);
module_exit(perpkt_exit);
MODULE_DESCRIPTION("Keep connections that reach a per-packet rule element on the host");
NPU_SUBSYS_DEFINE(.precheck = perpkt_precheck, .status = perpkt_status);

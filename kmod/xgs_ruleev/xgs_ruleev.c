// SPDX-License-Identifier: GPL-2.0
/* ruleev: advance the vendor policy revision after a rule change that can affect an offloaded
 * connection, so offloaded connections are re-judged. Sources: nf_tables commits (a rule change
 * advances it when the fingerprint of the in-scope rules changed), iptables-legacy table replaces,
 * ipset changes (delayed and rate limited; no-op messages ignored), route and rule changes that
 * cover an offloaded connection, and bridge VLAN changes. Every rule set walk also feeds perpkt,
 * ttlkeep, dscpkeep and brnf. */
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/workqueue.h>
#include <linux/fs.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/mutex.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/nsproxy.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/fib_notifier.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <net/ip_fib.h>
#include <net/ip6_fib.h>
#include <net/switchdev.h>
#include <linux/inetdevice.h>
#include <linux/netfilter/x_tables.h>
#include <net/netfilter/nf_tables.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/netlink.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <linux/netfilter/nfnetlink.h>
#include "../npu/npu_core.h"
#include "../npu/npu_nft.h"
#include "../npu/rule_scope.h"
#include "xgs_ruleev_nft.h"
#include "xgs_ruleev_fib.h"
#include "xgs_ruleev_ct.h"
#include "xgs_ruleev_ipset.h"
#include "xgs_ruleev_legacy.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("XGS136: bump SFOS policy revision on nf_tables commits, legacy table replaces and ipset updates");
MODULE_VERSION("2026.12.09-nft");

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = advance the revision after a rule change");
static unsigned int delay_ms = 200;
module_param(delay_ms, uint, 0644);
MODULE_PARM_DESC(delay_ms, "delay that coalesces a burst (ms)");
static bool ipset_enable = true;
module_param(ipset_enable, bool, 0644);
MODULE_PARM_DESC(ipset_enable, "1 = advance the revision after set member changes (ipset, nf_tables named sets)");
static unsigned int ipset_min_interval_ms = 1000;
module_param(ipset_min_interval_ms, uint, 0644);
MODULE_PARM_DESC(ipset_min_interval_ms, "minimum interval between two set-triggered advances (ms, at most 60000)");

#define MAX_MS 60000U

static atomic_long_t bumps = ATOMIC_LONG_INIT(0);	/* advances after a walk */
static atomic_long_t bump_errors = ATOMIC_LONG_INIT(0);
static atomic_long_t walk_errors = ATOMIC_LONG_INIT(0);
static atomic_long_t nft_commits = ATOMIC_LONG_INIT(0);	/* class A commits */
static atomic_long_t nft_elem_events = ATOMIC_LONG_INIT(0);	/* class B commits */
static atomic_long_t nft_other = ATOMIC_LONG_INIT(0);	/* class C commits */
static atomic_long_t nft_skips = ATOMIC_LONG_INIT(0);	/* walks that left the in-scope rules as they were */
static atomic_long_t legacy_replaces = ATOMIC_LONG_INIT(0);
static atomic_long_t ipset_events = ATOMIC_LONG_INIT(0); /* add/del messages + successful flush/swap */
static atomic_long_t ipset_errors = ATOMIC_LONG_INIT(0); /* add/del messages that returned an error */
static atomic_long_t ipset_same = ATOMIC_LONG_INIT(0);   /* add/del messages that changed no member */
static atomic_long_t ipset_bumps = ATOMIC_LONG_INIT(0);  /* set-triggered advances */
static atomic_long_t vlan_events = ATOMIC_LONG_INIT(0);  /* bridge VLAN table and vlan_filtering changes */
static atomic_t ipset_hooked = ATOMIC_INIT(0);
static atomic_t nft_hooked = ATOMIC_INIT(0);
static atomic_t legacy_hooked = ATOMIC_INIT(0);

static int get_stat(char *buf, const struct kernel_param *kp)
{
	return sprintf(buf, "%ld\n", atomic_long_read(kp->arg));
}
static const struct kernel_param_ops stat_ops = { .get = get_stat };
static int get_flag(char *buf, const struct kernel_param *kp)
{
	return sprintf(buf, "%d\n", atomic_read(kp->arg));
}
static const struct kernel_param_ops flag_ops = { .get = get_flag };
module_param_cb(bumps, &stat_ops, &bumps, 0444);
module_param_cb(bump_errors, &stat_ops, &bump_errors, 0444);
module_param_cb(walk_errors, &stat_ops, &walk_errors, 0444);
module_param_cb(nft_commits, &stat_ops, &nft_commits, 0444);
module_param_cb(nft_elem_events, &stat_ops, &nft_elem_events, 0444);
module_param_cb(nft_other, &stat_ops, &nft_other, 0444);
module_param_cb(nft_skips, &stat_ops, &nft_skips, 0444);
module_param_cb(legacy_replaces, &stat_ops, &legacy_replaces, 0444);
module_param_cb(ipset_events, &stat_ops, &ipset_events, 0444);
module_param_cb(ipset_errors, &stat_ops, &ipset_errors, 0444);
module_param_cb(ipset_same, &stat_ops, &ipset_same, 0444);
module_param_cb(ipset_bumps, &stat_ops, &ipset_bumps, 0444);
module_param_cb(vlan_events, &stat_ops, &vlan_events, 0444);
module_param_cb(ipset_hooked, &flag_ops, &ipset_hooked, 0444);
module_param_cb(nft_hooked, &flag_ops, &nft_hooked, 0444);
module_param_cb(legacy_hooked, &flag_ops, &legacy_hooked, 0444);

/* the policy revision is advanced inside the kernel (npu_sfos.c), no /proc/sys write */
static bool write_newevent(void)
{
	if (!npu_sfos_newevent())
		return true;
	atomic_long_inc(&bump_errors);
	return false;
}

static int offload_set(const char *val, const struct kernel_param *kp)
{
	bool v;

	if (kstrtobool(val, &v))
		return -EINVAL;
	return npu_sfos_offload_mode_set(v);
}
static int offload_get(char *buf, const struct kernel_param *kp)
{
	int v = npu_sfos_offload_mode_get();

	if (v < 0)
		return v;
	return sprintf(buf, "%d\n", v);
}
static const struct kernel_param_ops offload_ops = { .set = offload_set, .get = offload_get };
module_param_cb(offload, &offload_ops, NULL, 0644);
MODULE_PARM_DESC(offload, "NPU connection offload gate (sp2fp offload_mode): write 1/0, reads the live value");

static int offload_resync_set(const char *val, const struct kernel_param *kp)
{
	bool v;

	if (kstrtobool(val, &v))
		return -EINVAL;
	return npu_sfos_offload_resync(v);
}
static const struct kernel_param_ops offload_resync_ops = { .set = offload_resync_set };
module_param_cb(offload_resync, &offload_resync_ops, NULL, 0200);
MODULE_PARM_DESC(offload_resync, "write 1/0 after an NPU restart: set the gate and push the USFP config word again");

static int newevent_set(const char *val, const struct kernel_param *kp)
{
	return npu_sfos_newevent();
}
static const struct kernel_param_ops newevent_ops = { .set = newevent_set };
module_param_cb(newevent, &newevent_ops, NULL, 0200);
MODULE_PARM_DESC(newevent, "write anything: advance the SFOS policy revision");

static int revision_get(char *buf, const struct kernel_param *kp)
{
	int v = npu_sfos_revision();

	if (v < 0)
		return v;
	return sprintf(buf, "%d\n", v);
}
static const struct kernel_param_ops revision_ops = { .get = revision_get };
module_param_cb(revision, &revision_ops, NULL, 0444);
MODULE_PARM_DESC(revision, "current SFOS policy revision");

/* ---------------- iptables-legacy ---------------- */

/* tables of init_net: found when x_tables was hooked or replaced since, with or without rules */
#define LEGACY_TABLES 16
static struct {
	u8 af;
	bool rules;
	char name[XT_TABLE_MAXNAMELEN];
} legacy_tab[LEGACY_TABLES];
static unsigned int legacy_unknown;	/* NN_FAM_* with a table that could not be read or recorded */
static DEFINE_SPINLOCK(legacy_lock);

/* NN_FAM_* whose iptables-legacy tables may hold rules */
unsigned int npu_ruleev_legacy(void)
{
	unsigned long flags;
	unsigned int i, m;

	spin_lock_irqsave(&legacy_lock, flags);
	m = legacy_unknown;
	for (i = 0; i < LEGACY_TABLES; i++)
		if (legacy_tab[i].name[0] && legacy_tab[i].rules)
			m |= ruleev_legacy_fam(legacy_tab[i].af);
	spin_unlock_irqrestore(&legacy_lock, flags);
	return m;
}

static int get_legacy(char *buf, const struct kernel_param *kp)
{
	return sprintf(buf, "%u\n", npu_ruleev_legacy());
}
static const struct kernel_param_ops legacy_ops = { .get = get_legacy };
module_param_cb(legacy, &legacy_ops, NULL, 0444);
MODULE_PARM_DESC(legacy, "families whose iptables-legacy tables may hold rules (1 ipv4, 2 ipv6, 16 arp)");

static void legacy_note(const struct xt_table *t)
{
	bool rules = ruleev_legacy_rules(t);
	unsigned int i, free = LEGACY_TABLES;
	unsigned long flags;

	spin_lock_irqsave(&legacy_lock, flags);
	for (i = 0; i < LEGACY_TABLES; i++) {
		if (!legacy_tab[i].name[0])
			free = min(free, i);
		else if (legacy_tab[i].af == t->af && !strcmp(legacy_tab[i].name, t->name))
			break;
	}
	if (i == LEGACY_TABLES && free < LEGACY_TABLES) {
		i = free;
		legacy_tab[i].af = t->af;
		strscpy(legacy_tab[i].name, t->name, sizeof(legacy_tab[i].name));
	}
	if (i < LEGACY_TABLES)
		legacy_tab[i].rules = rules;
	else
		legacy_unknown |= ruleev_legacy_fam(t->af);	/* no slot: assume rules */
	spin_unlock_irqrestore(&legacy_lock, flags);
}

static void legacy_reset(void)
{
	unsigned long flags;

	spin_lock_irqsave(&legacy_lock, flags);
	memset(legacy_tab, 0, sizeof(legacy_tab));
	legacy_unknown = 0;
	spin_unlock_irqrestore(&legacy_lock, flags);
}

/* ---------------- the walk ---------------- */

/* Every A commit and legacy replace queues this work. Consumers follow the rule set even while
 * advances are off. */
static bool need_bump;		/* another source asks for an advance */
static atomic_t a_pending = ATOMIC_INIT(0);
static u64 scope_digest;	/* bump_fn only */
static bool scope_primed;

static void bump_fn(struct work_struct *w)
{
	unsigned int a = atomic_xchg(&a_pending, 0);
	bool need = xchg(&need_bump, false), bump;
	struct nn_ruleset *rs = npu_nft_walk();
	u64 d = 0;

	if (IS_ERR(rs)) {
		atomic_long_inc(&walk_errors);
		rs = NULL;
	} else {
		d = nn_digest(rs);
	}
	bump = ruleev_nft_bump(a, !!rs, rs && rs->blind, scope_primed, scope_digest, d, need);
	if (rs) {
		scope_digest = d;
		scope_primed = true;
	}
	npu_perpkt_rescan(rs);
	npu_ttlkeep_rescan(rs);
	npu_dscpkeep_rescan(rs);
	if (npu_brnf_recompute(rs, true))
		bump = true;
	npu_nft_free(rs);
	if (!bump)
		atomic_long_inc(&nft_skips);
	else if (READ_ONCE(enable) && write_newevent())
		atomic_long_inc(&bumps);
}
static DECLARE_DELAYED_WORK(bump_work, bump_fn);
static DEFINE_SPINLOCK(refresh_lock);
static bool refresh_running;

static unsigned long ruleev_delay(void)
{
	return msecs_to_jiffies(min(READ_ONCE(delay_ms), MAX_MS));
}

void npu_ruleev_refresh(void)
{
	unsigned long flags;

	spin_lock_irqsave(&refresh_lock, flags);
	if (refresh_running && READ_ONCE(enable)) {
		WRITE_ONCE(need_bump, true);
		queue_delayed_work(system_wq, &bump_work, ruleev_delay());
	}
	spin_unlock_irqrestore(&refresh_lock, flags);
}

bool npu_ruleev_kick(void)
{
	unsigned long flags;
	bool running;

	spin_lock_irqsave(&refresh_lock, flags);
	running = refresh_running;
	if (running)
		queue_delayed_work(system_wq, &bump_work, ruleev_delay());
	spin_unlock_irqrestore(&refresh_lock, flags);
	return running;
}

/* a rule change: a sliding delay coalesces the burst into one walk */
static void rules_changed(void)
{
	atomic_inc(&a_pending);
	mod_delayed_work(system_wq, &bump_work, ruleev_delay());
}

/* ---------------- set members (ipset, nf_tables named sets) ---------------- */

static unsigned long set_last_bump;	/* jiffies; set_bump_fn and set_note only */
static bool set_ever_bumped;

static void set_bump_fn(struct work_struct *w)
{
	WRITE_ONCE(set_last_bump, jiffies);
	WRITE_ONCE(set_ever_bumped, true);
	if (write_newevent())
		atomic_long_inc(&ipset_bumps);
}
static DECLARE_DELAYED_WORK(set_work, set_bump_fn);

static void set_note(void)
{
	if (!READ_ONCE(ipset_enable))
		return;
	/* already queued: that advance runs after this event and covers it. No mod_delayed_work, so
	 * continuous events cannot push it out forever. While one runs (dequeued) this queues another. */
	if (delayed_work_pending(&set_work))
		return;
	queue_delayed_work(system_wq, &set_work,
			   ruleev_set_delay(jiffies, ruleev_delay(),
					    msecs_to_jiffies(min(READ_ONCE(ipset_min_interval_ms), MAX_MS)),
					    READ_ONCE(set_last_bump), READ_ONCE(set_ever_bumped)));
}

/* ---------------- nf_tables commits ---------------- */

static unsigned int nft_net_id;		/* nf_tables_net_id, read when hooked */

/* nf_tables_commit(net, skb), commit_mutex held: class the transactions */
static int nft_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct net *net = (struct net *)regs_get_kernel_argument(regs, 0);
	struct nftables_pernet *nft_net;
	struct nft_trans *trans;
	int cls = RULEEV_C;

	if (net != &init_net)
		return 1;
	nft_net = net_generic(net, READ_ONCE(nft_net_id));
	list_for_each_entry(trans, &nft_net->commit_list, list) {
		int ctl = 0;

		if (trans->msg_type == NFT_MSG_NEWSETELEM || trans->msg_type == NFT_MSG_DELSETELEM ||
		    trans->msg_type == NFT_MSG_DESTROYSETELEM) {
			const struct nft_set *set = nft_trans_elem_set(trans);

			ctl = nft_set_is_anonymous(set) || set->dtype == NFT_DATA_VERDICT;
		}
		cls = ruleev_commit_merge(cls, trans->msg_type, ctl);
		if (cls == RULEEV_A)
			break;
	}
	*(int *)ri->data = cls;
	return 0;
}

/* 0: committed (and the mutex released); anything else was aborted or replayed */
static int nft_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (regs_return_value(regs))
		return 0;
	switch (*(int *)ri->data) {
	case RULEEV_A:
		atomic_long_inc(&nft_commits);
		rules_changed();
		break;
	case RULEEV_B:
		atomic_long_inc(&nft_elem_events);
		set_note();
		break;
	default:
		atomic_long_inc(&nft_other);
	}
	return 0;
}

static struct kretprobe nft_rp;
static bool nft_registered;	/* under hook_lock */

static int nft_missed_get(char *buf, const struct kernel_param *kp)
{
	return sprintf(buf, "%d\n", READ_ONCE(nft_rp.nmissed));
}
static const struct kernel_param_ops nft_missed_ops = { .get = nft_missed_get };
module_param_cb(nft_missed, &nft_missed_ops, NULL, 0444);
MODULE_PARM_DESC(nft_missed, "nf_tables commits not seen: no free return probe instance");

/* xt_replace_table(table, num_counters, newinfo, error); the old info is returned, NULL on failure */
static int xt_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (current->nsproxy && current->nsproxy->net_ns != &init_net)
		return 1;
	*(const struct xt_table **)ri->data = (const struct xt_table *)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int xt_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (!regs_return_value(regs))
		return 0;
	atomic_long_inc(&legacy_replaces);
	legacy_note(*(const struct xt_table **)ri->data);	/* the caller still holds the table mutex */
	WRITE_ONCE(need_bump, true);
	rules_changed();
	return 0;
}

static struct kretprobe xt_rp;
static bool xt_registered;	/* under hook_lock */
static DEFINE_MUTEX(hook_lock);

/* caller holds hook_lock. An unregistered kretprobe cannot be registered again as is (kp.addr
 * set): re-initialise each time. nf_tables_net_id is not exported. */
static int nft_hook_locked(bool quiet)
{
	unsigned long id;
	int ret;

	if (nft_registered)
		return 0;
	id = npu_ksym("nf_tables:nf_tables_net_id");
	if (!id)
		return -ENOENT;
	WRITE_ONCE(nft_net_id, *(unsigned int *)id);
	nft_rp = (struct kretprobe){ .kp.symbol_name = "nf_tables:nf_tables_commit", .entry_handler = nft_entry,
				     .handler = nft_ret, .data_size = sizeof(int), .maxactive = 2 * num_possible_cpus() };
	ret = register_kretprobe(&nft_rp);
	if (ret < 0) {
		if (!quiet || ret != -ENOENT)
			pr_warn("ruleev: hook nf_tables failed: %d\n", ret);
		return ret;
	}
	nft_registered = true;
	atomic_set(&nft_hooked, 1);
	return 0;
}

static void nft_unhook_locked(void)
{
	if (!nft_registered)
		return;
	unregister_kretprobe(&nft_rp);
	nft_registered = false;
	atomic_set(&nft_hooked, 0);
}

/* Replaces before the hook were not seen: read the tables that exist. symbol_get() takes
 * GPL-only exports and holds x_tables meanwhile; xt_find_table is a plain export. Without the
 * entry points every family counts as holding rules. */
static void legacy_scan(void)
{
	struct ruleev_xt x = { .find = (void *)npu_ksym("x_tables:xt_find_table"),
			       .find_lock = symbol_get(xt_find_table_lock),
			       .unlock = symbol_get(xt_table_unlock) };
	unsigned int unknown = NN_FAM_IPV4 | NN_FAM_IPV6 | NN_FAM_ARP;
	unsigned long flags;

	if (x.find && x.find_lock && x.unlock)
		unknown = ruleev_legacy_scan(&x, &init_net, legacy_note);
	else
		pr_warn("ruleev: x_tables lookup unavailable, legacy tables count as in use\n");
	if (x.find_lock)
		symbol_put(xt_find_table_lock);
	if (x.unlock)
		symbol_put(xt_table_unlock);
	spin_lock_irqsave(&legacy_lock, flags);
	legacy_unknown |= unknown;
	spin_unlock_irqrestore(&legacy_lock, flags);
}

static int xt_hook_locked(bool quiet)
{
	int ret;

	if (xt_registered)
		return 0;
	xt_rp = (struct kretprobe){ .kp.symbol_name = "x_tables:xt_replace_table", .entry_handler = xt_entry,
				    .handler = xt_ret, .data_size = sizeof(struct xt_table *), .maxactive = 16 };
	ret = register_kretprobe(&xt_rp);
	if (ret < 0) {
		if (!quiet || ret != -ENOENT)
			pr_warn("ruleev: hook x_tables failed: %d\n", ret);
		return ret;
	}
	legacy_reset();
	legacy_scan();
	xt_registered = true;
	atomic_set(&legacy_hooked, 1);
	return 0;
}

static void xt_unhook_locked(void)
{
	if (!xt_registered)
		return;
	unregister_kretprobe(&xt_rp);
	legacy_reset();
	xt_registered = false;
	atomic_set(&legacy_hooked, 0);
}

/* ---------------- ipset ---------------- */

/* ip_set.ko exports, taken with symbol_get while hooked: npu.ko does not depend on ip_set.ko */
static ip_set_id_t (*ipset_get_byname)(struct net *net, const char *name, struct ip_set **set);
static void (*ipset_put_byindex)(struct net *net, ip_set_id_t index);

struct ipset_ad {
	int single;
	int may_change;
};

/* The element of a one-element message is tested the way "ipset test" does (ip_set_utest).
 * The caller holds the nfnl ipset lock, which destroy also needs: the set outlives the call
 * without the reference held here. */
static int ipset_may_change(const struct nfnl_info *info, const struct nlattr * const attr[], bool del)
{
	struct nlattr *tb[IPSET_ATTR_ADT_MAX + 1] = {};
	struct ip_set *set;
	ip_set_id_t id;
	u32 lineno = 0;
	int ret;

	if (!attr[IPSET_ATTR_SETNAME])
		return 0;	/* rejected by ip_set_ad */
	id = ipset_get_byname(info->net, nla_data(attr[IPSET_ATTR_SETNAME]), &set);
	if (id == IPSET_INVALID_ID)
		return 0;
	ipset_put_byindex(info->net, id);
	if (nla_parse_nested(tb, IPSET_ATTR_ADT_MAX, attr[IPSET_ATTR_DATA], set->type->adt_policy, NULL))
		return 1;
	rcu_read_lock_bh();
	ret = set->variant->uadt(set, tb, IPSET_TEST, &lineno, 0, 0);
	rcu_read_unlock_bh();
	if (ret < 0)
		return 1;
	return del ? ret > 0 : ret == 0;
}

/* ip_set_uadd()/ip_set_udel(skb, info, attr): nfnetlink has parsed attr[] against the ipset
 * policy before the call */
static int ipset_ad_entry(struct kretprobe_instance *ri, struct pt_regs *regs, bool del)
{
	const struct nfnl_info *info = (const void *)regs->si;
	const struct nlattr * const *attr = (const void *)regs->dx;
	struct ipset_ad *d = (void *)ri->data;

	d->single = ruleev_ipset_single(attr[IPSET_ATTR_DATA], attr[IPSET_ATTR_ADT]);
	d->may_change = d->single ? ipset_may_change(info, attr, del) : 1;
	return 0;
}
static int ipset_add_entry(struct kretprobe_instance *ri, struct pt_regs *regs) { return ipset_ad_entry(ri, regs, false); }
static int ipset_del_entry(struct kretprobe_instance *ri, struct pt_regs *regs) { return ipset_ad_entry(ri, regs, true); }

static int ipset_ad_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const struct ipset_ad *d = (void *)ri->data;
	int ret = (int)regs_return_value(regs);

	atomic_long_inc(&ipset_events);
	if (ret)
		atomic_long_inc(&ipset_errors);
	if (ruleev_ipset_changed(d->single, d->may_change, ret))
		set_note();
	else
		atomic_long_inc(&ipset_same);
	return 0;
}

/* ip_set_flush()/ip_set_swap(): nfnetlink callbacks, 0 = success */
static int ipset_ok_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	if (!(int)regs_return_value(regs)) {
		atomic_long_inc(&ipset_events);
		set_note();
	}
	return 0;
}

static void ipset_symbols_put(void)
{
	if (ipset_get_byname)
		symbol_put(ip_set_get_byname);
	if (ipset_put_byindex)
		symbol_put(ip_set_put_byindex);
	ipset_get_byname = NULL;
	ipset_put_byindex = NULL;
}

#define IPSET_NPROBES 4
static const char *const ipset_syms[IPSET_NPROBES] = {
	"ip_set:ip_set_uadd", "ip_set:ip_set_udel", "ip_set:ip_set_flush", "ip_set:ip_set_swap",
};
static struct kretprobe ipset_rp[IPSET_NPROBES];
static struct kretprobe *ipset_rps[IPSET_NPROBES];
static bool ipset_registered;

/* caller holds hook_lock. An unregistered kretprobe cannot be registered again as is (kp.addr
 * set): re-initialise each time. Symbols are "module:symbol", looked up in ip_set.ko only (the
 * callbacks are static). */
static int ipset_hook_locked(bool quiet)
{
	int i, ret;

	if (ipset_registered)
		return 0;
	ipset_get_byname = symbol_get(ip_set_get_byname);
	ipset_put_byindex = symbol_get(ip_set_put_byindex);
	if (!ipset_get_byname || !ipset_put_byindex) {
		ipset_symbols_put();
		return -ENOENT;
	}
	for (i = 0; i < IPSET_NPROBES; i++) {
		memset(&ipset_rp[i], 0, sizeof(ipset_rp[i]));
		ipset_rp[i].kp.symbol_name = ipset_syms[i];
		ipset_rp[i].handler = i < 2 ? ipset_ad_ret : ipset_ok_ret;
		ipset_rp[i].entry_handler = i == 0 ? ipset_add_entry : i == 1 ? ipset_del_entry : NULL;
		ipset_rp[i].data_size = i < 2 ? sizeof(struct ipset_ad) : 0;
		ipset_rp[i].maxactive = 8;      /* callbacks are serialised under nfnl_lock(IPSET); 8 is enough */
		ipset_rps[i] = &ipset_rp[i];
	}
	ret = register_kretprobes(ipset_rps, IPSET_NPROBES);
	if (ret < 0) {
		ipset_symbols_put();
		if (!quiet || ret != -ENOENT)     /* -ENOENT = ip_set not loaded */
			pr_warn("ruleev: hook ip_set failed: %d\n", ret);
		return ret;
	}
	ipset_registered = true;
	atomic_set(&ipset_hooked, 1);
	npu_vinfo("ruleev: watching ip_set add/del/flush/swap, min interval %u ms\n", ipset_min_interval_ms);
	return 0;
}

static void ipset_unhook_locked(void)
{
	if (!ipset_registered)
		return;
	unregister_kretprobes(ipset_rps, IPSET_NPROBES);
	ipset_symbols_put();
	ipset_registered = false;
	atomic_set(&ipset_hooked, 0);
}


static int ruleev_mod_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	struct module *mod = data;

	if (strcmp(mod->name, "ip_set") && strcmp(mod->name, "nf_tables") && strcmp(mod->name, "x_tables"))
		return NOTIFY_DONE;
	mutex_lock(&hook_lock);
	if (action == MODULE_STATE_LIVE) {
		if (!strcmp(mod->name, "ip_set"))
			ipset_hook_locked(false);
		else if (!strcmp(mod->name, "nf_tables"))
			nft_hook_locked(false);
		else
			xt_hook_locked(false);
	} else if (action == MODULE_STATE_GOING) {
		if (!strcmp(mod->name, "ip_set")) {
			ipset_unhook_locked();
		} else if (!strcmp(mod->name, "nf_tables")) {
			nft_unhook_locked();
			rules_changed();	/* its rules are gone */
		} else {
			xt_unhook_locked();
			rules_changed();
		}
		pr_info("ruleev: %s going, unhooked\n", mod->name);
	}
	mutex_unlock(&hook_lock);
	return NOTIFY_DONE;
}
static struct notifier_block ruleev_nb = { .notifier_call = ruleev_mod_notify };

/* Bridge VLAN table changes (PVID, tagged/untagged, membership, vlan_filtering) reach the blocking
 * switchdev chain for every port. An offloaded bridged flow keeps its classification and egress tag
 * (l2fwd), so it is re-judged like after a rule change. */
static int vlan_notify(struct notifier_block *nb, unsigned long event, void *ptr)
{
	const struct switchdev_notifier_port_obj_info *obj = ptr;
	const struct switchdev_notifier_port_attr_info *attr = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	bool hit, sw;

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	/* a veth joining a container bridge gets its default VLAN too; no NPU flow passes there */
	rcu_read_lock();
	sw = npu_sw_dev(dev);
	rcu_read_unlock();
	if (sw)
		return NOTIFY_DONE;
	switch (event) {
	case SWITCHDEV_PORT_OBJ_ADD:
	case SWITCHDEV_PORT_OBJ_DEL:
		hit = obj->obj->id == SWITCHDEV_OBJ_ID_PORT_VLAN;
		break;
	case SWITCHDEV_PORT_ATTR_SET:
		hit = attr->attr->id == SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING;
		break;
	default:
		hit = false;
	}
	if (hit) {
		atomic_long_inc(&vlan_events);
		npu_ruleev_refresh();
	}
	return NOTIFY_DONE;
}
static struct notifier_block vlan_nb = { .notifier_call = vlan_notify };


static void fib_hook(void);
static struct notifier_block ctmark_nb;
static bool ctmark_registered;

static int __init ruleev_init(void)
{
	int ret;

	BUILD_BUG_ON((int)RULEEV_NEWTABLE != NFT_MSG_NEWTABLE || (int)RULEEV_NEWRULE != NFT_MSG_NEWRULE ||
		     (int)RULEEV_NEWSETELEM != NFT_MSG_NEWSETELEM || (int)RULEEV_DELSETELEM != NFT_MSG_DELSETELEM ||
		     (int)RULEEV_NEWFLOWTABLE != NFT_MSG_NEWFLOWTABLE || (int)RULEEV_DESTROYTABLE != NFT_MSG_DESTROYTABLE ||
		     (int)RULEEV_DESTROYSETELEM != NFT_MSG_DESTROYSETELEM ||
		     (int)RULEEV_DESTROYFLOWTABLE != NFT_MSG_DESTROYFLOWTABLE || (int)RULEEV_DELOBJ != NFT_MSG_DELOBJ ||
		     RULEEV_IPCT_MARK != IPCT_MARK);
	atomic_set(&a_pending, 0);
	need_bump = false;
	scope_primed = false;
	ret = register_module_notifier(&ruleev_nb);
	if (ret) {
		pr_err("ruleev: register_module_notifier failed: %d\n", ret);
		return ret;
	}
	/* attach to what is loaded; the rest (-ENOENT) when it loads. The notifier is registered
	 * first; both run under hook_lock. */
	mutex_lock(&hook_lock);
	ipset_hook_locked(true);
	nft_hook_locked(true);
	xt_hook_locked(true);
	mutex_unlock(&hook_lock);
	fib_hook();
	register_switchdev_blocking_notifier(&vlan_nb);	/* cannot fail: blocking_notifier_chain_register */
	ret = nf_conntrack_register_chain_notifier(&init_net, &ctmark_nb);
	if (ret)
		pr_warn("ruleev: conntrack notifier failed: %d\n", ret);
	ctmark_registered = !ret;
	spin_lock_bh(&refresh_lock);
	refresh_running = true;
	spin_unlock_bh(&refresh_lock);
	/* the first walk: the fingerprint to compare with, and the consumers' first rule set */
	queue_delayed_work(system_wq, &bump_work, 0);
	return 0;
}

/* ---------------- routes and policy rules ----------------
 * FIB entry and rule events are coalesced into one bump. A route replaced with identical
 * attributes is skipped, and so is a route change no offloaded connection has an address in.
 * The dump replayed by register_fib_notifier() fills the fingerprint table without bumping. */
static bool fib_enable = true;
module_param(fib_enable, bool, 0644);
MODULE_PARM_DESC(fib_enable, "bump the policy revision after IPv4/IPv6 route or rule changes");
static atomic_long_t fib_events = ATOMIC_LONG_INIT(0);
static atomic_long_t fib_bumps = ATOMIC_LONG_INIT(0);
static atomic_long_t fib_same = ATOMIC_LONG_INIT(0);
static atomic_long_t fib_skips = ATOMIC_LONG_INIT(0);	/* changes no offloaded connection was inside */
static long stat_fib_events, stat_fib_bumps, stat_fib_same, stat_fib_routes, stat_fib_skips;
static bool fib_registered, fib_dumping;
static DEFINE_SPINLOCK(fib_lock);
static struct ruleev_fib_tab fib_tab;

static int get_fib_stat(char *buf, const struct kernel_param *kp)
{
	long v;

	if (kp->arg == &stat_fib_events)
		v = atomic_long_read(&fib_events);
	else if (kp->arg == &stat_fib_bumps)
		v = atomic_long_read(&fib_bumps);
	else if (kp->arg == &stat_fib_same)
		v = atomic_long_read(&fib_same);
	else if (kp->arg == &stat_fib_skips)
		v = atomic_long_read(&fib_skips);
	else
		v = READ_ONCE(fib_tab.used);
	return sprintf(buf, "%ld\n", v);
}
static const struct kernel_param_ops fib_stat_ops = { .get = get_fib_stat };
module_param_cb(fib_events, &fib_stat_ops, &stat_fib_events, 0444);
module_param_cb(fib_bumps, &fib_stat_ops, &stat_fib_bumps, 0444);
module_param_cb(fib_same, &fib_stat_ops, &stat_fib_same, 0444);
module_param_cb(fib_routes, &fib_stat_ops, &stat_fib_routes, 0444);
module_param_cb(fib_skips, &fib_stat_ops, &stat_fib_skips, 0444);

/* prefixes changed since the last bump, under fib_lock; fib_all: a change of unknown reach */
#define FIB_PREFIXES 32
struct fib_pfx {
	u8 family, len;
	union nf_inet_addr a;
};
static struct fib_pfx fib_pfx[FIB_PREFIXES];
static unsigned int fib_npfx;
static bool fib_all;

static bool pfx_has(const struct fib_pfx *p, u8 family, const union nf_inet_addr *a)
{
	if (p->family != family)
		return false;
	if (family == AF_INET)
		return !((p->a.ip ^ a->ip) & inet_make_mask(p->len));
	return ipv6_prefix_equal(&p->a.in6, &a->in6, p->len);
}

struct fib_scan {
	const struct fib_pfx *p;
	unsigned int n;
	bool hit;
};

static int fib_offloaded_in(struct nf_conn *ct, void *data)
{
	struct fib_scan *sc = data;
	u8 family = nf_ct_l3num(ct);
	unsigned int i, d;

	if (sc->hit || !ct->ustentry || !UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_CONNECTION_OFFLOADED))
		return 0;
	for (i = 0; i < sc->n; i++)
		for (d = 0; d < IP_CT_DIR_MAX; d++)
			if (pfx_has(&sc->p[i], family, &ct->tuplehash[d].tuple.src.u3) ||
			    pfx_has(&sc->p[i], family, &ct->tuplehash[d].tuple.dst.u3))
				sc->hit = true;
	return 0;
}

static void fib_bump_fn(struct work_struct *w)
{
	static struct fib_pfx p[FIB_PREFIXES];	/* only this work uses it */
	struct fib_scan sc = { .p = p };
	struct nf_ct_iter_data it = { .net = &init_net, .data = &sc };
	bool all;

	spin_lock_bh(&fib_lock);
	all = fib_all;
	sc.n = fib_npfx;
	memcpy(p, fib_pfx, sizeof(p));
	fib_all = false;
	fib_npfx = 0;
	spin_unlock_bh(&fib_lock);
	if (!all) {
		nf_ct_iterate_cleanup_net(fib_offloaded_in, &it);
		if (!sc.hit) {
			atomic_long_inc(&fib_skips);
			return;
		}
	}
	if (write_newevent())
		atomic_long_inc(&fib_bumps);
}

/* caller holds fib_lock */
static void fib_note(u8 family, const void *dst, u8 len)
{
	struct fib_pfx *p;

	if (fib_npfx == FIB_PREFIXES) {
		fib_all = true;
		return;
	}
	p = &fib_pfx[fib_npfx++];
	memset(p, 0, sizeof(*p));
	p->family = family;
	p->len = len;
	memcpy(&p->a, dst, family == AF_INET ? 4 : 16);
}
static DECLARE_DELAYED_WORK(fib_work, fib_bump_fn);

static void fib_nhc_print(const struct fib_nh_common *nhc, struct ruleev_fib_val *v)
{
	v->oif = nhc->nhc_oif;
	v->gw_family = nhc->nhc_gw_family;
	v->nh_flags = nhc->nhc_flags;
	v->nh_scope = nhc->nhc_scope;
	if (nhc->nhc_gw_family == AF_INET)
		v->gw[0] = (__force u32)nhc->nhc_gw.ipv4;
	else if (nhc->nhc_gw_family == AF_INET6)
		memcpy(v->gw, &nhc->nhc_gw.ipv6, sizeof(v->gw));
}

/* false: the route has no single-nexthop fingerprint (multipath, nexthop object, encap) */
static bool fib4_print(const struct fib_entry_notifier_info *n, struct ruleev_fib_key *k,
		       struct ruleev_fib_val *v)
{
	const struct fib_info *fi = n->fi;

	k->family = AF_INET;
	k->tb = n->tb_id;
	k->dst[0] = n->dst;
	k->dst_len = n->dst_len;
	if (fi->nh || fi->fib_nhs != 1 || fi->fib_nh[0].fib_nh_lws)
		return false;
	v->metric = fi->fib_priority;
	v->mtu = fi->fib_mtu;
	v->flags = fi->fib_flags;
	v->prefsrc[0] = (__force u32)fi->fib_prefsrc;
	v->type = n->type;
	v->dscp = (__force u8)n->dscp;
	v->scope = fi->fib_scope;
	v->protocol = fi->fib_protocol;
	fib_nhc_print(&fi->fib_nh[0].nh_common, v);
	return true;
}

static bool fib6_print(const struct fib6_entry_notifier_info *n, struct ruleev_fib_key *k,
		       struct ruleev_fib_val *v)
{
	const struct fib6_info *rt = n->rt;

	k->family = AF_INET6;
	k->tb = rt->fib6_table->tb6_id;
	memcpy(k->dst, &rt->fib6_dst.addr, sizeof(k->dst));
	k->dst_len = rt->fib6_dst.plen;
	memcpy(k->src, &rt->fib6_src.addr, sizeof(k->src));
	k->src_len = rt->fib6_src.plen;
	if (n->nsiblings || READ_ONCE(rt->fib6_nsiblings) || rt->nh || rt->fib6_nh[0].fib_nh_lws)
		return false;
	v->metric = rt->fib6_metric;
	v->mtu = rt->fib6_pmtu;
	v->flags = rt->fib6_flags & ~RTF_EXPIRES;	/* lifetime refresh, not a forwarding change */
	memcpy(v->prefsrc, &rt->fib6_prefsrc.addr, sizeof(v->prefsrc));
	v->type = rt->fib6_type;
	v->protocol = rt->fib6_protocol;
	fib_nhc_print(&rt->fib6_nh[0].nh_common, v);
	return true;
}

/* true: a replace/add that leaves the route as stored; otherwise its prefix is noted */
static bool fib_same_route(unsigned long event, struct fib_notifier_info *info)
{
	struct ruleev_fib_key k;
	struct ruleev_fib_val v;
	bool print;
	int changed;

	memset(&k, 0, sizeof(k));
	memset(&v, 0, sizeof(v));
	if (info->family == AF_INET)
		print = fib4_print(container_of(info, struct fib_entry_notifier_info, info), &k, &v);
	else
		print = fib6_print(container_of(info, struct fib6_entry_notifier_info, info), &k, &v);
	spin_lock_bh(&fib_lock);
	changed = ruleev_fib_entry(&fib_tab, event == FIB_EVENT_ENTRY_REPLACE || event == FIB_EVENT_ENTRY_ADD,
				   &k, print ? &v : NULL);
	if (changed && !READ_ONCE(fib_dumping))
		fib_note(k.family, k.dst, k.dst_len);
	spin_unlock_bh(&fib_lock);
	return !changed;
}

static int fib_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct fib_notifier_info *info = ptr;

	switch (event) {
	case FIB_EVENT_ENTRY_REPLACE:
	case FIB_EVENT_ENTRY_APPEND:
	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_DEL:
		if (info->family == AF_INET || info->family == AF_INET6) {
			if (fib_same_route(event, info)) {
				atomic_long_inc(&fib_same);
				return NOTIFY_DONE;
			}
			break;
		}
		fallthrough;	/* multicast routing (RTNL_FAMILY_IPMR/IP6MR): reach unknown */
	case FIB_EVENT_RULE_ADD:
	case FIB_EVENT_RULE_DEL:
		if (READ_ONCE(fib_dumping))
			return NOTIFY_DONE;
		spin_lock_bh(&fib_lock);
		fib_all = true;
		spin_unlock_bh(&fib_lock);
		break;
	default:
		return NOTIFY_DONE;
	}
	if (READ_ONCE(fib_dumping) || !READ_ONCE(fib_enable))
		return NOTIFY_DONE;
	atomic_long_inc(&fib_events);
	mod_delayed_work(system_wq, &fib_work, msecs_to_jiffies(min(READ_ONCE(delay_ms), MAX_MS)));
	return NOTIFY_DONE;
}
static struct notifier_block fib_nb = { .notifier_call = fib_event };

static void fib_hook(void)
{
	int i, ret = -EBUSY;

	WRITE_ONCE(fib_dumping, true);
	/* -EBUSY: FIB changed during the dump; the notifier is unregistered again, so the table
	 * (whose routes may be gone) is reset without the lock */
	for (i = 0; i < 5 && ret == -EBUSY; i++) {
		ruleev_fib_reset(&fib_tab);
		ret = register_fib_notifier(&init_net, &fib_nb, NULL, NULL);
	}
	WRITE_ONCE(fib_dumping, false);
	if (ret)
		pr_warn("ruleev: register_fib_notifier failed: %d\n", ret);
	else
		fib_registered = true;
}

/* ---------------- conntrack marks ---------------- */
static atomic_long_t ctmark_bumps = ATOMIC_LONG_INIT(0);
module_param_cb(ctmark_bumps, &stat_ops, &ctmark_bumps, 0444);

static int ctmark_event(struct notifier_block *nb, unsigned long events, void *ptr)
{
	struct nf_conn *ct = ((const struct nf_ct_event *)ptr)->ct;

	if (ruleev_ct_rejudge(events, ct->ustentry && UST_CHECK_FLAG_ATOMIC(ct, UST_FLAG_CONNECTION_OFFLOADED))) {
		atomic_long_inc(&ctmark_bumps);
		npu_ruleev_refresh();
	}
	return NOTIFY_DONE;
}
static struct notifier_block ctmark_nb = { .notifier_call = ctmark_event };

static void __exit ruleev_exit(void)
{
	spin_lock_bh(&refresh_lock);
	refresh_running = false;
	spin_unlock_bh(&refresh_lock);
	unregister_switchdev_blocking_notifier(&vlan_nb);
	if (ctmark_registered)
		nf_conntrack_unregister_chain_notifier(&init_net, &ctmark_nb);
	ctmark_registered = false;
	if (fib_registered)
		unregister_fib_notifier(&init_net, &fib_nb);
	fib_registered = false;
	cancel_delayed_work_sync(&fib_work);
	unregister_module_notifier(&ruleev_nb);
	mutex_lock(&hook_lock);
	ipset_unhook_locked();
	nft_unhook_locked();
	xt_unhook_locked();
	mutex_unlock(&hook_lock);
	cancel_delayed_work_sync(&bump_work);
	cancel_delayed_work_sync(&set_work);
	npu_brnf_recompute(NULL, false);
}

module_init(ruleev_init);
module_exit(ruleev_exit);

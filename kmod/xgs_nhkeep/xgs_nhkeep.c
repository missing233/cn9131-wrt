// SPDX-License-Identifier: GPL-2.0
/* nhkeep: keep neighbours behind NPU flows with traffic from going STALE: mark them used, probe
 * them on entering DELAY, and re-announce valid neighbours when a device's offload is re-enabled. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kprobes.h>
#include <linux/netdevice.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/bitmap.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <net/neighbour.h>
#include <net/arp.h>
#include <net/ndisc.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/sfos/ust/nf_conntrack_ust.h>
#include <net/netfilter/sfos/ust/ust_kapi.h>
#include <net/sfos/fastpath/sp_defs.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>
#include <uapi/net/sfos/fastpath/fastpath_defs.h>
#include <net/net_namespace.h>
#include "../npu/npu_core.h"
#include "../xgs_ndev.h"
#include "nhkeep_wake.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("Keep neighbours of active NPU next hops confirmed (XGS136 NPU offload)");

static unsigned long marked;
module_param(marked, ulong, 0444);
MODULE_PARM_DESC(marked, "NPU statistics updates that marked a next hop active");
static unsigned long used;
module_param(used, ulong, 0444);
MODULE_PARM_DESC(used, "neighbour use events sent for active next hops");
static unsigned long probes;
module_param(probes, ulong, 0444);
MODULE_PARM_DESC(probes, "unicast probes sent for active neighbours in DELAY");
static unsigned long wakes;
module_param(wakes, ulong, 0444);
MODULE_PARM_DESC(wakes, "unicast probes sent when a STALE neighbour on an NPU next hop device entered DELAY");
static unsigned long resyncs;
module_param(resyncs, ulong, 0444);
MODULE_PARM_DESC(resyncs, "neighbours handed to the vendor next hop handler again when offload came back on their device");

#define NHKEEP_TICK	HZ
/* Activity seen in the last one to two windows counts; NPU statistics arrive well within it. */
#define NHKEEP_WINDOW	10

static DECLARE_BITMAP(active_map[2], NHOP_UNASSIGNED);
static unsigned int cur;
static unsigned int ticks;
static struct delayed_work tick_work;
static struct proc_dir_entry *active_file;

static bool nhop_active(u16 idx)
{
	return idx != NHOP_UNASSIGNED && (test_bit(idx, active_map[0]) || test_bit(idx, active_map[1]));
}

static int refresh_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct nf_conn *ct = (void *)regs->di;
	const struct nf_ct_offload_stats *st = (void *)regs->si;
	unsigned long *map = active_map[READ_ONCE(cur)];
	int dir;

	/* update_tcp_timeout() passes no statistics: not a traffic report */
	if (!st || !ct->ustentry)
		return 0;
	for (dir = 0; dir < IP_CT_DIR_MAX; dir++) {
		u16 idx = UST_GET_fp_nhop_index_p(ct, dir);

		if (st[dir].packets && idx != NHOP_UNASSIGNED) {
			set_bit(idx, map);
			marked++;
		}
	}
	return 0;
}
static struct kprobe refresh_probe = {.symbol_name = "fp2sp_ct_refresh_acct_pkts", .pre_handler = refresh_pre};

/* __neigh_event_send() is entered only for a neighbour not CONNECTED, DELAY or PROBE; STALE leaves it
 * in DELAY. The caller holds the neighbour (RCU); the solicit hooks run without n->lock, as from
 * neigh_probe(). */
static int wake_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	*(struct neighbour **)ri->data = (struct neighbour *)regs->di;
	return 0;
}
static int wake_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct neighbour *n = *(struct neighbour **)ri->data;

	if (nhkeep_wake_needed(READ_ONCE(n->nud_state), READ_ONCE(n->fp_nhop.index), xgs_fp_capable(n->dev),
			       xgs_fp_offload_disable(n->dev)) && n->ops->solicit) {
		n->ops->solicit(n, NULL);
		wakes++;
	}
	return 0;
}
static struct kretprobe wake_probe = {.kp.symbol_name = "__neigh_event_send", .entry_handler = wake_entry,
	.handler = wake_ret, .data_size = sizeof(struct neighbour *), .maxactive = 64};

struct collect {
	struct neighbour **n;
	unsigned int len, max;
};

static void collect_one(struct neighbour *n, void *arg)
{
	struct collect *c = arg;
	u16 idx = READ_ONCE(n->fp_nhop.index);

	if (!nhop_active(idx) || c->len == c->max)
		return;
	neigh_hold(n);
	c->n[c->len++] = n;
}

static void keep_table(struct neigh_table *tbl)
{
	struct collect c = {.max = atomic_read(&tbl->entries)};
	unsigned int i;

	if (!c.max)
		return;
	c.n = kmalloc_array(c.max, sizeof(*c.n), GFP_KERNEL);
	if (!c.n)
		return;
	neigh_for_each(tbl, collect_one, &c);
	for (i = 0; i < c.len; i++) {
		struct neighbour *n = c.n[i];

		/* REACHABLE: records the use; STALE: starts DELAY, as a transmit would */
		neigh_event_send(n, NULL);
		used++;
		/* the solicit hooks run without n->lock, as from neigh_probe() */
		if (READ_ONCE(n->nud_state) == NUD_DELAY && n->ops->solicit) {
			n->ops->solicit(n, NULL);
			probes++;
		}
		neigh_release(n);
	}
	kfree(c.n);
}

/* sp_dev_set_offload(dev, false): dev_set_offload() calls it only on a change, under RTNL */
struct resync {
	struct list_head list;
	struct net_device *dev;
};
static LIST_HEAD(resync_list);
static DEFINE_SPINLOCK(resync_lock);
static struct work_struct resync_work;

struct resync_arg {
	struct net_device *dev;
	bool off;
};

static int resync_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct resync_arg *a = (void *)ri->data;

	a->dev = (struct net_device *)regs->di;
	a->off = (u8)regs->si;
	return a->off;		/* offload disabled: nothing to do on return */
}
static int resync_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct resync_arg *a = (void *)ri->data;
	struct resync *r = kmalloc(sizeof(*r), GFP_ATOMIC);
	unsigned long flags;

	if (!r)
		return 0;
	dev_hold(a->dev);
	r->dev = a->dev;
	spin_lock_irqsave(&resync_lock, flags);
	list_add_tail(&r->list, &resync_list);
	spin_unlock_irqrestore(&resync_lock, flags);
	schedule_work(&resync_work);
	return 0;
}
static struct kretprobe resync_probe = {.kp.symbol_name = "sp_dev_set_offload", .entry_handler = resync_entry,
	.handler = resync_ret, .data_size = sizeof(struct resync_arg), .maxactive = 16};

struct resync_collect {
	struct collect c;
	const struct net_device *dev;
};

static void resync_one(struct neighbour *n, void *arg)
{
	struct resync_collect *rc = arg;

	if (n->dev != rc->dev || rc->c.len == rc->c.max ||
	    !nhkeep_resync_needed(READ_ONCE(n->nud_state), xgs_fp_capable(n->dev), xgs_fp_offload_disable(n->dev)))
		return;
	neigh_hold(n);
	rc->c.n[rc->c.len++] = n;
}

static void resync_table(struct neigh_table *tbl, const struct net_device *dev)
{
	struct resync_collect rc = {.c.max = atomic_read(&tbl->entries), .dev = dev};
	unsigned int i;

	if (!rc.c.max)
		return;
	rc.c.n = kmalloc_array(rc.c.max, sizeof(*rc.c.n), GFP_KERNEL);
	if (!rc.c.n)
		return;
	neigh_for_each(tbl, resync_one, &rc);
	for (i = 0; i < rc.c.len; i++) {
		/* as __neigh_notify() does on a state change; the handler looks at the flag and the state itself */
		l3_nhop_handler(rc.c.n[i], RTM_NEWNEIGH);
		resyncs++;
		neigh_release(rc.c.n[i]);
	}
	kfree(rc.c.n);
}

static void resync_run(struct work_struct *work)
{
	struct resync *r, *tmp;
	LIST_HEAD(todo);

	spin_lock_irq(&resync_lock);
	list_splice_init(&resync_list, &todo);
	spin_unlock_irq(&resync_lock);
	list_for_each_entry_safe(r, tmp, &todo, list) {
		resync_table(&arp_tbl, r->dev);
		resync_table(&nd_tbl, r->dev);
		dev_put(r->dev);
		kfree(r);
	}
}

static void tick(struct work_struct *work)
{
	keep_table(&arp_tbl);
	keep_table(&nd_tbl);
	if (++ticks % NHKEEP_WINDOW == 0) {
		unsigned int next = !cur;

		bitmap_zero(active_map[next], NHOP_UNASSIGNED);
		WRITE_ONCE(cur, next);
	}
	schedule_delayed_work(&tick_work, NHKEEP_TICK);
}

struct dev_count {
	const struct net_device *dev;
	unsigned int n;
};

static void count_one(struct neighbour *n, void *arg)
{
	struct dev_count *c = arg;

	if (n->dev == c->dev && nhop_active(READ_ONCE(n->fp_nhop.index)))
		c->n++;
}

/* bondnh: a neighbour on a bond (or a bridge or VLAN above one) keeps its shared next hop disabled;
 * its flows use the private one */
static void count_private(const struct neighbour *n, u16 idx, void *arg)
{
	struct dev_count *c = arg;

	if (n->dev == c[0].dev && nhop_active(idx))
		c[n->tbl->family == AF_INET6].n++;
}

/* /proc/npu/nhkeep: devices whose neighbours are next hops (shared or bondnh private) of NPU flows that
 * carried traffic in the last one to two windows, per address family */
static int active_show(struct seq_file *s, void *unused)
{
	struct net_device *dev;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		struct dev_count c[2] = {{.dev = dev}, {.dev = dev}}, *c4 = &c[0], *c6 = &c[1];

		neigh_for_each(&arp_tbl, count_one, c4);
		neigh_for_each(&nd_tbl, count_one, c6);
		npu_bondnh_for_each_route(count_private, c);
		if (c4->n || c6->n)
			seq_printf(s, "%s ifindex=%d nhops4=%u nhops6=%u\n", dev->name, dev->ifindex, c4->n, c6->n);
	}
	rcu_read_unlock();
	return 0;
}

static int __init xgs_nhkeep_init(void)
{
	int err;

	BUILD_BUG_ON(offsetof(struct nf_conn, ustentry) != 0xb0);
	BUILD_BUG_ON(offsetof(struct neighbour, fp_nhop) != 0x84);
	BUILD_BUG_ON(offsetof(struct ust_entry, spfp_ust.fp_nhop_index_p) != 0xc8);	/* sp2fp sp_nhop_copy_ct */
	BUILD_BUG_ON(NHOP_UNASSIGNED != 65535);
	bitmap_zero(active_map[0], NHOP_UNASSIGNED);
	bitmap_zero(active_map[1], NHOP_UNASSIGNED);
	cur = 0;
	ticks = 0;
	INIT_DELAYED_WORK(&tick_work, tick);
	INIT_WORK(&resync_work, resync_run);
	err = register_kprobe(&refresh_probe);
	if (err)
		return err;
	err = register_kretprobe(&wake_probe);
	if (err) {
		unregister_kprobe(&refresh_probe);
		return err;
	}
	err = register_kretprobe(&resync_probe);
	if (err) {
		unregister_kretprobe(&wake_probe);
		unregister_kprobe(&refresh_probe);
		return err;
	}
	active_file = proc_create_single("nhkeep", 0444, npu_proc_dir, active_show);
	if (!active_file) {
		unregister_kretprobe(&resync_probe);
		flush_work(&resync_work);
		unregister_kretprobe(&wake_probe);
		unregister_kprobe(&refresh_probe);
		return -ENOMEM;
	}
	schedule_delayed_work(&tick_work, NHKEEP_TICK);
	return 0;
}

static void __exit xgs_nhkeep_exit(void)
{
	proc_remove(active_file);
	unregister_kretprobe(&resync_probe);
	flush_work(&resync_work);
	unregister_kretprobe(&wake_probe);
	unregister_kprobe(&refresh_probe);
	cancel_delayed_work_sync(&tick_work);
}

module_init(xgs_nhkeep_init);
module_exit(xgs_nhkeep_exit);

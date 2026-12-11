// SPDX-License-Identifier: GPL-2.0
/* npu.ko: starts the subsystems in table order, stops them in reverse. A failing subsystem is
 * disabled alone. Per-subsystem switch: /sys/module/npu/parameters/<name> (1 start, 0 stop). */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/err.h>
#include "npu_core.h"
#include "npu_netns.h"

#define NPU_VERSION "1.0.9-r9"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("XGS136 NPU/ASIC integration: subsystems leds portleds l2port fwdct ruleev perpkt dscpkeep ttlkeep brnf brnh l3dev lifmode hwdom npuctl sfpm bondnh nhkeep l2fwd vlif devstats");
MODULE_VERSION(NPU_VERSION);

/* subsystem table: order = start order; stop is the reverse */
extern const struct npu_subsys npu_subsys_leds, npu_subsys_portleds, npu_subsys_fwdct, npu_subsys_ruleev, npu_subsys_perpkt,
	npu_subsys_dscpkeep, npu_subsys_ttlkeep, npu_subsys_brnf,
	npu_subsys_brnh, npu_subsys_l3dev, npu_subsys_lifmode, npu_subsys_hwdom, npu_subsys_l2port,
	npu_subsys_npuctl, npu_subsys_sfpm, npu_subsys_bondnh, npu_subsys_nhkeep, npu_subsys_l2fwd, npu_subsys_vlif,
	npu_subsys_devstats;

enum { S_LEDS, S_PORTLEDS, S_L2PORT, S_FWDCT, S_RULEEV, S_PERPKT, S_DSCPKEEP, S_TTLKEEP, S_BRNF, S_BRNH, S_L3DEV, S_LIFMODE, S_HWDOM, S_NPUCTL, S_SFPM, S_BONDNH, S_NHKEEP, S_L2FWD, S_VLIF, S_DEVSTATS, S_NR };

static const struct npu_subsys *const npu_order[S_NR] = {
	[S_BONDNH]  = &npu_subsys_bondnh,
	[S_NHKEEP]  = &npu_subsys_nhkeep,	/* needs sp2fp (kprobe on fp2sp_ct_refresh_acct_pkts) */
	[S_LEDS]    = &npu_subsys_leds,	/* no dependencies; first, the boot blink */
	[S_PORTLEDS] = &npu_subsys_portleds,	/* needs PortN and ledtrig-netdev; read by switchd */
	[S_L2PORT]  = &npu_subsys_l2port,	/* no dependencies; running before any bridge exists (boot default) */
	[S_FWDCT]   = &npu_subsys_fwdct,	/* needs nf_conntrack (UST); sysinit starts it after sp2fp */
	[S_RULEEV]  = &npu_subsys_ruleev,	/* needs sp2fp and sfos_hooks (npu_sfos.c); follows nf_tables when loaded */
	[S_PERPKT]  = &npu_subsys_perpkt,	/* needs sp2fp and sfos_hooks; ruleev drives its rescans */
	[S_DSCPKEEP] = &npu_subsys_dscpkeep,
	[S_TTLKEEP] = &npu_subsys_ttlkeep,	/* needs sp2fp and sfos_hooks (npu_sfos.c) */
	[S_BRNF]    = &npu_subsys_brnf,	/* follows br_netfilter (module notifier) */
	[S_BRNH]    = &npu_subsys_brnh,	/* needs PortN (ABI self-check); before lifmode */
	[S_L3DEV]   = &npu_subsys_l3dev,	/* needs PortN */
	[S_LIFMODE] = &npu_subsys_lifmode,	/* needs PortN and the LIFs */
	[S_HWDOM]   = &npu_subsys_hwdom,	/* members written by switchd */
	[S_NPUCTL]  = &npu_subsys_npuctl,	/* needs mv-pcimux0 (mv_giu_drv), in the NPU namespace once it exists */
	[S_SFPM]    = &npu_subsys_sfpm,	/* fed by npud over the npuctl channel */
	[S_L2FWD]   = &npu_subsys_l2fwd,	/* needs sp2fp (kprobe on fp2sp_ct_refresh_acct_pkts) */
	[S_VLIF]    = &npu_subsys_vlif,	/* needs usfp_firewall (fw_fp_delete_lif) and PortN */
	[S_DEVSTATS] = &npu_subsys_devstats,	/* needs sp2fp (kprobe on nf_ct_offload_acct_updates) */
};

enum npu_state { ST_OFF, ST_RUNNING, ST_FAILED, ST_STOPPED };
static const char *const npu_state_name[] = { "off", "running", "failed", "stopped" };

struct npu_sub_state {
	bool want;			/* load parameter npu.<name> (default 1) */
	enum npu_state state;
	int err;			/* result of the last start */
	unsigned int starts;		/* successful starts */
	char why[160];			/* failure reason */
};

static struct npu_sub_state npu_st[S_NR] = {
	[0 ... S_NR - 1] = { .want = true },
	[S_DSCPKEEP] = { .want = false },	/* off until enabled (IPv4 only) */
};
static DEFINE_MUTEX(npu_lock);		/* start/stop and status */
static bool npu_ready;			/* module_init finished: switch writes take effect at once */

struct proc_dir_entry *npu_proc_dir;
struct kobject *npu_sysfs_kobj;

static int npu_start(int i)
{
	const struct npu_subsys *s = npu_order[i];
	struct npu_sub_state *st = &npu_st[i];
	int err;

	lockdep_assert_held(&npu_lock);
	if (st->state == ST_RUNNING)
		return 0;
	st->why[0] = 0;
	if (s->precheck) {
		err = s->precheck(st->why, sizeof(st->why));
		if (err)
			goto fail;
	}
	if (s->pre_start)
		s->pre_start();
	err = s->init();
	if (err) {
		snprintf(st->why, sizeof(st->why), "init returned %pe", ERR_PTR(err));
		goto fail;
	}
	if (s->post_start)
		s->post_start();
	st->state = ST_RUNNING;
	st->err = 0;
	st->starts++;
	pr_info("npu: %s started\n", s->name);
	return 0;
fail:
	st->state = ST_FAILED;
	st->err = err;
#ifdef XGS_VERBOSE
	pr_err("npu: %s not started: %s\n", s->name, st->why[0] ? st->why : "?");
#else
	pr_err("npu: %s failed to start (%d)\n", s->name, err);
#endif
	return err;
}

static void npu_stop(int i)
{
	const struct npu_subsys *s = npu_order[i];
	struct npu_sub_state *st = &npu_st[i];

	lockdep_assert_held(&npu_lock);
	if (st->state != ST_RUNNING)
		return;
	if (s->pre_stop)
		s->pre_stop();
	s->exit();
	st->state = ST_STOPPED;
	pr_info("npu: %s stopped\n", s->name);
}

static int npu_switch_set(const char *val, const struct kernel_param *kp)
{
	struct npu_sub_state *st = kp->arg;
	int i = st - npu_st, err = 0;
	bool v;

	if (kstrtobool(val, &v))
		return -EINVAL;
	mutex_lock(&npu_lock);
	st->want = v;
	if (npu_ready) {
		if (v)
			err = npu_start(i);
		else
			npu_stop(i);
	}
	mutex_unlock(&npu_lock);
	return err;
}

static int npu_switch_get(char *buf, const struct kernel_param *kp)
{
	const struct npu_sub_state *st = kp->arg;

	return sprintf(buf, "%d\n", READ_ONCE(st->state) == ST_RUNNING);
}

static const struct kernel_param_ops npu_switch_ops = {
	.set = npu_switch_set,
	.get = npu_switch_get,
};

#define NPU_SWITCH(n, idx)							\
	module_param_cb(n, &npu_switch_ops, &npu_st[idx], 0644);		\
	MODULE_PARM_DESC(n, "subsystem " #n ": 1 = start, 0 = stop (load default 1, dscpkeep 0); reads 1 while running")
NPU_SWITCH(leds, S_LEDS);
NPU_SWITCH(portleds, S_PORTLEDS);
NPU_SWITCH(l2port, S_L2PORT);
NPU_SWITCH(fwdct, S_FWDCT);
NPU_SWITCH(ruleev, S_RULEEV);
NPU_SWITCH(perpkt, S_PERPKT);
NPU_SWITCH(dscpkeep, S_DSCPKEEP);
NPU_SWITCH(ttlkeep, S_TTLKEEP);
NPU_SWITCH(brnf, S_BRNF);
NPU_SWITCH(brnh, S_BRNH);
NPU_SWITCH(bondnh, S_BONDNH);
NPU_SWITCH(l3dev, S_L3DEV);
NPU_SWITCH(lifmode, S_LIFMODE);
NPU_SWITCH(hwdom, S_HWDOM);
NPU_SWITCH(npuctl, S_NPUCTL);
NPU_SWITCH(sfpm, S_SFPM);
NPU_SWITCH(nhkeep, S_NHKEEP);
NPU_SWITCH(l2fwd, S_L2FWD);
NPU_SWITCH(vlif, S_VLIF);
NPU_SWITCH(devstats, S_DEVSTATS);

/* status: "<name> <state> <errno> <starts> <reason>[ <key>=<value>...]" per subsystem */
static int npu_status_fmt(char *buf, size_t len)
{
	int i, n = 0;

	mutex_lock(&npu_lock);
	for (i = 0; i < S_NR; i++) {
		const struct npu_sub_state *st = &npu_st[i];

		n += scnprintf(buf + n, len - n, "%s %s %d %u %s", npu_order[i]->name,
			       npu_state_name[st->state], st->err, st->starts, st->why[0] ? st->why : "-");
		if (st->state == ST_RUNNING && npu_order[i]->status) {
			n += scnprintf(buf + n, len - n, " ");
			n += npu_order[i]->status(buf + n, len - n);
		}
		n += scnprintf(buf + n, len - n, "\n");
	}
	mutex_unlock(&npu_lock);
	return n;
}

static int npu_status_get(char *buf, const struct kernel_param *kp)
{
	return npu_status_fmt(buf, PAGE_SIZE);
}

static const struct kernel_param_ops npu_status_ops = { .get = npu_status_get };
module_param_cb(status, &npu_status_ops, NULL, 0444);
MODULE_PARM_DESC(status, "per subsystem: <name> <off|running|failed|stopped> <errno> <starts> <reason> [key=value...]");

static int npu_proc_status_show(struct seq_file *m, void *v)
{
	char *buf = kmalloc(PAGE_SIZE, GFP_KERNEL);

	if (!buf)
		return -ENOMEM;
	seq_printf(m, "# npu %s\n# name state errno starts reason [key=value...]\n", NPU_VERSION);
	npu_status_fmt(buf, PAGE_SIZE);
	seq_puts(m, buf);
	kfree(buf);
	return 0;
}

static int __init npu_init(void)
{
	int i, err;

	npu_proc_dir = proc_mkdir("npu", NULL);
	if (!npu_proc_dir)
		return -ENOMEM;
	if (!proc_create_single("status", 0444, npu_proc_dir, npu_proc_status_show)) {
		proc_remove(npu_proc_dir);
		return -ENOMEM;
	}
	npu_sysfs_kobj = kobject_create_and_add("npu", kernel_kobj);
	if (!npu_sysfs_kobj) {
		proc_remove(npu_proc_dir);
		return -ENOMEM;
	}
	err = npu_netns_init();
	if (err) {
		kobject_put(npu_sysfs_kobj);
		proc_remove(npu_proc_dir);
		return err;
	}
	npu_prophandler_init();
	err = npu_brmst_init();
	if (err) {
		npu_prophandler_exit();
		npu_netns_exit();
		kobject_put(npu_sysfs_kobj);
		proc_remove(npu_proc_dir);
		return err;
	}

	mutex_lock(&npu_lock);
	for (i = 0; i < S_NR; i++)
		if (npu_st[i].want)
			npu_start(i);
	npu_ready = true;
	mutex_unlock(&npu_lock);
	pr_info("npu: %s loaded\n", NPU_VERSION);
	return 0;
}

static void __exit npu_exit(void)
{
	int i;

	mutex_lock(&npu_lock);
	npu_ready = false;
	for (i = S_NR - 1; i >= 0; i--)
		npu_stop(i);
	mutex_unlock(&npu_lock);
	npu_brmst_exit();
	npu_prophandler_exit();
	npu_sfos_exit();
	/* after the subsystems: npuctl holds a device of that namespace until it stops */
	npu_netns_exit();
	kobject_put(npu_sysfs_kobj);
	proc_remove(npu_proc_dir);
	pr_info("npu: unloaded\n");
}

module_init(npu_init);
module_exit(npu_exit);

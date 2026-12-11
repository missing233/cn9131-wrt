// SPDX-License-Identifier: GPL-2.0
/* vlif: NPU LIFs for the (port, VID) pairs bridged frames arrive on, beyond the PortN and 802.1Q
 * LIFs the vendor creates. Static set: the VLAN table of filtering-bridge members; dynamic set:
 * pairs reported on demand, deleted when idle. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/if_vlan.h>
#include <linux/if_bridge.h>
#include <linux/etherdevice.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/bitmap.h>
#include <linux/slab.h>
#include <net/net_namespace.h>
#include <net/switchdev.h>
#include <net/sfos/fastpath/fastpath_core.h>
#include "../xgs_ndev.h"
#include "../npu/npu_core.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("NPU LIFs for bridged (port, VLAN) pairs");

static unsigned int idle_sec = 300;
module_param(idle_sec, uint, 0644);
MODULE_PARM_DESC(idle_sec, "delete an on-demand LIF after this many seconds without traffic (default 300, the bridge FDB ageing)");
static unsigned long added, deleted, update_err, full;
module_param(added, ulong, 0444);
module_param(deleted, ulong, 0444);
module_param(update_err, ulong, 0444);
MODULE_PARM_DESC(update_err, "LIF add/delete RPCs the NPU refused");
module_param(full, ulong, 0444);
MODULE_PARM_DESC(full, "(port, VID) pairs left without a LIF because the table was full");

#define VLIF_MAX 1024
#define VLIF_DYN_MAX 256
#define VLIF_DEBOUNCE_MS 100
#define VLIF_GC_MS 30000
#define LIF_M_ALL 0xff			/* add: the NPU allocates the LIF (usfp_rh lif_add_update) */

struct vlif_entry {
	int ifindex;			/* 0 = free */
	u16 vid;
	u16 mtu;			/* as programmed */
	u8 lif;
	u8 up;				/* exists on the NPU */
	u8 dyn;				/* on demand: deleted when idle */
	u8 keep;			/* reconcile scratch */
	unsigned long used;		/* dyn: last traffic */
	char name[IFNAMSIZ];
};
static struct vlif_entry tab[VLIF_MAX];
static unsigned int count, dyn_count;
static DEFINE_SPINLOCK(tab_lock);	/* hooks add and touch, the worker programs */
static struct delayed_work work;
static enum sp2fp_rc (*delete_lif)(const struct lif_index *);	/* usfp_firewall fw_fp_delete_lif, not exported */
static struct module *usfp_mod;
static struct proc_dir_entry *proc_file;
static bool running;

static struct vlif_entry *find(int ifindex, u16 vid)
{
	unsigned int i;

	for (i = 0; i < VLIF_MAX; i++)
		if (READ_ONCE(tab[i].ifindex) == ifindex && READ_ONCE(tab[i].vid) == vid)
			return &tab[i];
	return NULL;
}

static struct vlif_entry *alloc(int ifindex, u16 vid, bool dyn)
{
	unsigned int i;

	if (count >= VLIF_MAX || (dyn && dyn_count >= VLIF_DYN_MAX)) {
		full++;
		return NULL;
	}
	for (i = 0; tab[i].ifindex; i++)
		;
	memset(&tab[i], 0, sizeof(tab[i]));
	tab[i].vid = vid;
	tab[i].dyn = dyn;
	tab[i].used = jiffies;
	WRITE_ONCE(tab[i].ifindex, ifindex);
	count++;
	dyn_count += dyn;
	return &tab[i];
}

static void kick(unsigned int delay_ms)
{
	if (READ_ONCE(running))
		mod_delayed_work(system_wq, &work, msecs_to_jiffies(delay_ms));
}

/* Request an on-demand LIF or mark it used. True once the LIF exists on the NPU. */
bool npu_vlif_seen(int ifindex, u16 vid)
{
	struct vlif_entry *e = find(ifindex, vid);

	if (e) {
		WRITE_ONCE(e->used, jiffies);
		return READ_ONCE(e->up);
	}
	spin_lock(&tab_lock);
	if (!find(ifindex, vid) && alloc(ifindex, vid, true))
		kick(0);
	spin_unlock(&tab_lock);
	return false;
}

/* ---- the LIF RPCs; tab_lock held, RTNL held (dev fields) ---- */
static int lif_add(struct vlif_entry *e, const struct net_device *dev)
{
	const struct sp2fp_cb_api *cb;
	struct fp_lif_config cfg;
	enum sp2fp_rc rc;

	memset(&cfg, 0, sizeof(cfg));
	cfg.index.port_id = e->lif;
	cfg.index.vlan_id = e->vid;
	ether_addr_copy(cfg.lif_info.my_mac.mac_addr, xgs_dev_addr(dev));
	cfg.lif_info.mtu = e->mtu;
	cfg.lif_info.fwd_mode = LIF_FWD_MODE_L2;
	rcu_read_lock();
	cb = rcu_dereference(sp2fp_cb_ptr);
	rc = cb && cb->sp2fp_update_lif ? cb->sp2fp_update_lif(&cfg, e->up ? LIF_M_MTU : LIF_M_ALL) : SP2FP_RC_GENERAL_ERROR;
	rcu_read_unlock();
	if (rc != SP2FP_RC_NO_ERROR) {
		update_err++;
		pr_warn_ratelimited("vlif: %s vid %u lif %u.%u: add rc=%d\n", e->name, e->vid, e->lif, e->vid, rc);
		return -EIO;
	}
	if (!e->up)
		added++;
	e->up = 1;
	return 0;
}

static void lif_del(struct vlif_entry *e)
{
	struct lif_index idx = { .vlan_id = e->vid, .port_id = e->lif };

	if (e->up && delete_lif(&idx) != SP2FP_RC_NO_ERROR)
		update_err++;
	else if (e->up)
		deleted++;
	count--;
	dyn_count -= e->dyn;
	WRITE_ONCE(e->ifindex, 0);
}

/* the VIDs of the 802.1Q devices on a port: the vendor owns those LIFs */
static void vlan_uppers(struct net_device *port, unsigned long *vids)
{
	struct net_device *up;
	struct list_head *iter;

	bitmap_zero(vids, VLAN_N_VID);
	netdev_for_each_upper_dev_rcu(port, up, iter)
		if (is_vlan_dev(up) && vlan_dev_vlan_proto(up) == htons(ETH_P_8021Q))
			set_bit(vlan_dev_vlan_id(up), vids);
}

struct want {
	int ifindex;
	u16 vid;
};

static int want_port(struct want *w, int n, struct net_device *port, struct net_device *member, unsigned long *vids)
{
	struct bridge_vlan_info vi;
	u16 vid;

	if (!xgs_lif_port(port))
		return n;
	vlan_uppers(port, vids);
	for (vid = 1; vid < VLAN_N_VID && n < VLIF_MAX; vid++) {
		if (br_vlan_get_info_rcu(member, vid, &vi) || test_bit(vid, vids))
			continue;
		w[n].ifindex = port->ifindex;
		w[n].vid = vid;
		n++;
	}
	return n;
}

/* the static set: (port, VID) of every VID a front-port member of a VLAN filtering bridge carries */
static int collect(struct want *w, unsigned long *vids)
{
	struct net_device *dev, *br, *low;
	struct list_head *iter;
	int n = 0;
	u16 proto;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		if (!(dev->priv_flags & IFF_BRIDGE_PORT))
			continue;
		br = netdev_master_upper_dev_get_rcu(dev);
		if (!br || !netif_is_bridge_master(br) || !br_vlan_enabled(br) || br_vlan_get_proto(br, &proto) || proto != ETH_P_8021Q)
			continue;
		if (!netif_is_bond_master(dev)) {
			n = want_port(w, n, dev, dev, vids);
			continue;
		}
		iter = &dev->adj_list.lower;
		while ((low = netdev_next_lower_dev_rcu(dev, &iter)))
			n = want_port(w, n, low, dev, vids);
	}
	rcu_read_unlock();
	return n;
}

/* An 802.1ad VLAN device of vid on dev (or on dev's bond) that is a bridge port. RCU. */
static bool ad_member(struct net_device *dev, struct net_device *member, u16 vid)
{
	struct net_device *up;
	struct list_head *iter;

	netdev_for_each_upper_dev_rcu(member ?: dev, up, iter)
		if (is_vlan_dev(up) && vlan_dev_vlan_proto(up) == htons(ETH_P_8021AD) && vlan_dev_vlan_id(up) == vid &&
		    (up->priv_flags & IFF_BRIDGE_PORT))
			return true;
	return false;
}

/* an on-demand entry is valid while no 802.1Q device on the port owns the VID and the port is
 * bridged without 802.1Q filtering, or has an 802.1ad device of the VID in a bridge; RTNL held */
static bool dyn_valid(const struct vlif_entry *e, struct net_device *dev, unsigned long *vids)
{
	struct net_device *br = NULL, *member;
	u16 proto = ETH_P_8021Q;
	bool ok;

	if (!dev || !xgs_lif_port(dev))
		return false;
	if (READ_ONCE(idle_sec) && time_after(jiffies, READ_ONCE(e->used) + READ_ONCE(idle_sec) * HZ))
		return false;
	rcu_read_lock();
	/* a bond slave is in the bridge through its bond (brnh asks for the slaves of a bond leg) */
	member = netif_is_bond_slave(dev) ? netdev_master_upper_dev_get_rcu(dev) : dev;
	if (member && (member->priv_flags & IFF_BRIDGE_PORT))
		br = netdev_master_upper_dev_get_rcu(member);
	ok = (br && netif_is_bridge_master(br) &&
	      (!br_vlan_enabled(br) || (!br_vlan_get_proto(br, &proto) && proto == ETH_P_8021AD))) ||
	     ad_member(dev, member, e->vid);
	if (ok) {
		vlan_uppers(dev, vids);
		ok = !test_bit(e->vid, vids);
	}
	rcu_read_unlock();
	return ok;
}

static void reconcile(struct work_struct *ws)
{
	struct want *w = kmalloc_array(VLIF_MAX, sizeof(*w), GFP_KERNEL);
	unsigned long *vids = bitmap_alloc(VLAN_N_VID, GFP_KERNEL);
	struct net_device *dev;
	struct vlif_entry *e;
	unsigned int i;
	int n, j;

	if (!w || !vids)
		goto out;
	rtnl_lock();
	n = collect(w, vids);
	spin_lock_bh(&tab_lock);
	for (i = 0; i < VLIF_MAX; i++)
		tab[i].keep = 0;
	for (j = 0; j < n; j++) {
		e = find(w[j].ifindex, w[j].vid);
		if (!e)
			e = alloc(w[j].ifindex, w[j].vid, false);
		if (!e)
			continue;
		if (e->dyn) {
			e->dyn = 0;
			dyn_count--;
		}
		e->keep = 1;
	}
	for (i = 0; i < VLIF_MAX; i++) {
		e = &tab[i];
		if (!e->ifindex)
			continue;
		dev = __dev_get_by_index(&init_net, e->ifindex);
		if (e->dyn ? !dyn_valid(e, dev, vids) : !e->keep || !dev) {
			lif_del(e);
			continue;
		}
		if (e->up && e->mtu == dev->mtu)
			continue;
		e->lif = xgs_fp_lifindex(dev);
		e->mtu = dev->mtu;
		strscpy(e->name, dev->name, IFNAMSIZ);
		lif_add(e, dev);
	}
	spin_unlock_bh(&tab_lock);
	rtnl_unlock();
	if (dyn_count)
		kick(VLIF_GC_MS);
out:
	kfree(w);
	bitmap_free(vids);
}

/* An 802.1Q device registering on a port gets its (port, VID) LIF from the vendor: release this one
 * first (priority above usfp_firewall's 0). RTNL held. */
static void vlan_dev_coming(struct net_device *vdev)
{
	struct vlif_entry *e;

	if (vlan_dev_vlan_proto(vdev) != htons(ETH_P_8021Q))
		return;
	spin_lock_bh(&tab_lock);
	e = find(vlan_dev_priv(vdev)->real_dev->ifindex, vlan_dev_vlan_id(vdev));
	if (e)
		lif_del(e);
	spin_unlock_bh(&tab_lock);
}

static int netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_REGISTER:
		if (is_vlan_dev(dev))
			vlan_dev_coming(dev);
		break;
	case NETDEV_CHANGEUPPER:
	case NETDEV_UNREGISTER:
	case NETDEV_CHANGEMTU:
		kick(VLIF_DEBOUNCE_MS);
		break;
	}
	return NOTIFY_DONE;
}
static struct notifier_block netdev_nb = { .notifier_call = netdev_event, .priority = 1 };

/* bridge VLAN table and vlan_filtering changes arrive on the blocking chain for every port */
static int switch_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	if (dev_net(switchdev_notifier_info_to_dev(ptr)) == &init_net)
		kick(VLIF_DEBOUNCE_MS);
	return NOTIFY_DONE;
}
static struct notifier_block switch_nb = { .notifier_call = switch_event };

/* resync: after an NPU restart the table is empty there; write 1 to program the table again */
static int resync_set(const char *val, const struct kernel_param *kp)
{
	unsigned int i;
	bool v;
	int ret = kstrtobool(val, &v);

	if (ret)
		return ret;
	if (!v)
		return 0;
	spin_lock_bh(&tab_lock);
	for (i = 0; i < VLIF_MAX; i++)
		tab[i].up = 0;
	spin_unlock_bh(&tab_lock);
	kick(0);
	return 0;
}
static const struct kernel_param_ops resync_ops = { .set = resync_set };
module_param_cb(resync, &resync_ops, NULL, 0200);

static int status_show(struct seq_file *s, void *unused)
{
	unsigned int i;

	spin_lock_bh(&tab_lock);
	for (i = 0; i < VLIF_MAX; i++) {
		const struct vlif_entry *e = &tab[i];

		if (!e->ifindex)
			continue;
		seq_printf(s, "%s vid=%u lif=%u.%u %s%s", e->name, e->vid, e->lif, e->vid, e->dyn ? "on-demand" : "static",
			   e->up ? "" : " pending");
		if (e->dyn)
			seq_printf(s, " idle=%lu", (jiffies - e->used) / HZ);
		seq_putc(s, '\n');
	}
	spin_unlock_bh(&tab_lock);
	return 0;
}

static int vlif_init(void)
{
	int err;

	BUILD_BUG_ON(sizeof(struct fp_lif_config) != 16);		/* lifmode checks the field layout at start */
	delete_lif = npu_text_sym("usfp_firewall:fw_fp_delete_lif");
	if (!delete_lif)
		return -ENOENT;
	usfp_mod = npu_sfos_hold_module(delete_lif);
	if (!usfp_mod)
		return -EBUSY;
	memset(tab, 0, sizeof(tab));
	count = dyn_count = 0;
	INIT_DELAYED_WORK(&work, reconcile);
	err = register_netdevice_notifier(&netdev_nb);
	if (err)
		goto put;
	err = register_switchdev_blocking_notifier(&switch_nb);
	if (err)
		goto netdev;
	proc_file = proc_create_single("vlif", 0444, npu_proc_dir, status_show);
	if (!proc_file) {
		err = -ENOMEM;
		goto sw;
	}
	WRITE_ONCE(running, true);
	kick(0);
	return 0;
sw:
	unregister_switchdev_blocking_notifier(&switch_nb);
netdev:
	unregister_netdevice_notifier(&netdev_nb);
put:
	module_put(usfp_mod);
	return err;
}

static void vlif_exit(void)
{
	unsigned int i;

	WRITE_ONCE(running, false);
	proc_remove(proc_file);
	unregister_switchdev_blocking_notifier(&switch_nb);
	unregister_netdevice_notifier(&netdev_nb);
	cancel_delayed_work_sync(&work);
	spin_lock_bh(&tab_lock);
	for (i = 0; i < VLIF_MAX; i++)
		if (tab[i].ifindex)
			lif_del(&tab[i]);
	spin_unlock_bh(&tab_lock);
	module_put(usfp_mod);
}

module_init(vlif_init);
module_exit(vlif_exit);

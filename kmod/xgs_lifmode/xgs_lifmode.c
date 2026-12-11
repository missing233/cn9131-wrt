// SPDX-License-Identifier: GPL-2.0
/* lifmode: keep each front-port LIF's L2/L3 mode in line with bridge membership.
 * An L3 LIF accepts unicast for one MAC only, so bridged ports and ports under a macvlan run L2. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/if_vlan.h>
#include <linux/if_arp.h>
#include <linux/etherdevice.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <net/net_namespace.h>
#include <net/sfos/fastpath/fastpath_core.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("Keep NPU LIF forwarding mode (L2/L3) in sync with bridge membership of front-panel ports");

/* struct offsets of the vendor SFOS 22.0.2 kernel */
#include "../xgs_ndev.h"

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = follow CHANGEUPPER and push LIF fwd mode (default), 0 = idle");

static unsigned int debounce_ms = 200;
module_param(debounce_ms, uint, 0644);
MODULE_PARM_DESC(debounce_ms, "delay after the last CHANGEUPPER before re-evaluating (default 200)");

static unsigned int update_mask = LIF_M_FWD;
module_param(update_mask, uint, 0644);
MODULE_PARM_DESC(update_mask, "LIF update mask sent to sp2fp_update_lif (default 0x4 = LIF_M_FWD; 0x1f = like NETDEV_UP)");

static bool sync_on_load = true;
module_param(sync_on_load, bool, 0444);
MODULE_PARM_DESC(sync_on_load, "push the mode of every fp_capable device once at load (default 1)");

static bool dry_run;
module_param(dry_run, bool, 0644);
MODULE_PARM_DESC(dry_run, "log what would be pushed, do not call the NPU");

static unsigned long st_events, st_runs, st_update, st_update_err, st_noapi, st_skipped;
module_param_named(stat_events, st_events, ulong, 0444);
module_param_named(stat_runs, st_runs, ulong, 0444);
module_param_named(stat_update, st_update, ulong, 0444);
module_param_named(stat_update_err, st_update_err, ulong, 0444);
module_param_named(stat_noapi, st_noapi, ulong, 0444);
module_param_named(stat_skipped, st_skipped, ulong, 0444);

/* pushed modes (written by the worker under rtnl; state reads hold the mutex) */
#define LM_SLOTS 256
struct lm_slot {
	int ifindex;			/* 0 = empty */
	u32 index_raw;			/* raw 32-bit lif_index */
	u8 mode;			/* LIF_FWD_MODE_* */
	u8 fail;			/* consecutive failures */
	char name[IFNAMSIZ];
};
static struct lm_slot lm_slots[LM_SLOTS];
static DEFINE_MUTEX(lm_mutex);
static struct delayed_work lm_work;
static unsigned int lm_retry;		/* automatic retries after a failure (reset by every new event) */

static const char *mode_name(u8 m)
{
	switch (m) {
	case LIF_FWD_MODE_L2: return "L2";
	case LIF_FWD_MODE_L3: return "L3";
	case LIF_FWD_MODE_BOTH: return "BOTH";
	default: return "?";
	}
}

/* Bond VLAN uppers have no per-member L3 LIF; use implicit L2 VLAN LIFs. */
static int lm_needs_l2(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return netif_is_bridge_master(dev) || is_vlan_dev(dev) || netif_is_macvlan(dev);
}

/* (rtnl) a macvlan directly on dev: frames for its address arrive on dev's LIF */
static bool lm_macvlan_under(struct net_device *dev)
{
	struct net_device *up;
	struct list_head *iter;

	netdev_for_each_upper_dev_rcu(dev, up, iter)
		if (netif_is_macvlan(up))
			return true;
	return false;
}

static u8 lm_desired_mode(struct net_device *dev)
{
	if (dev->priv_flags & IFF_EBRIDGE)
		return LIF_FWD_MODE_BOTH;
	if (dev->priv_flags & IFF_BRIDGE_PORT)
		return LIF_FWD_MODE_L2;
	if ((dev->priv_flags & IFF_BONDING) && (dev->flags & IFF_SLAVE)) {
		struct net_device *m = netdev_master_upper_dev_get(dev);

        if (m) {
            struct netdev_nested_priv priv = {0};
            int l2;
            rcu_read_lock();
            l2 = netdev_walk_all_upper_dev_rcu(m, lm_needs_l2, &priv);
            rcu_read_unlock();
            if (l2 > 0) return LIF_FWD_MODE_L2;
        }
	}
	return lm_macvlan_under(dev) ? LIF_FWD_MODE_L2 : LIF_FWD_MODE_L3;
}

static struct lm_slot *lm_find(int ifindex, bool create)
{
	struct lm_slot *free = NULL;
	int i;

	for (i = 0; i < LM_SLOTS; i++) {
		if (lm_slots[i].ifindex == ifindex)
			return &lm_slots[i];
		if (!free && !lm_slots[i].ifindex)
			free = &lm_slots[i];
	}
	if (create && free) {
		memset(free, 0, sizeof(*free));
		free->ifindex = ifindex;
	}
	return create ? free : NULL;
}

static void lm_forget(int ifindex)
{
	struct lm_slot *s;

	mutex_lock(&lm_mutex);
	s = lm_find(ifindex, false);
	if (s)
		memset(s, 0, sizeof(*s));
	mutex_unlock(&lm_mutex);
}

static void lm_fill(struct fp_lif_config *cfg, struct net_device *dev, int lif, u16 vid, u8 mode)
{
	const u8 *a = xgs_dev_addr(dev);

	memset(cfg, 0, sizeof(*cfg));
	cfg->index.port_id = lif;
	cfg->index.vlan_id = vid;
	if (a && dev->type == ARPHRD_ETHER)
		ether_addr_copy(cfg->lif_info.my_mac.mac_addr, a);
	cfg->lif_info.mtu = dev->mtu;
	cfg->lif_info.fwd_mode = mode;
	cfg->lif_info.admin_disabled = !(dev->flags & IFF_UP);
	cfg->lif_info.offload_disabled = xgs_fp_offload_disable(dev);
}

/* returns this round's failure count */
static int lm_sync(void)
{
	struct net_device *dev;
	int fails = 0;
	u16 mask = update_mask & 0x1f;

	if (!(mask & LIF_M_FWD))
		mask |= LIF_M_FWD;

	rtnl_lock();
	mutex_lock(&lm_mutex);
	st_runs++;
	for_each_netdev(&init_net, dev) {
		struct fp_lif_config cfg;
		const struct sp2fp_cb_api *cb;
		struct lm_slot *s;
		enum sp2fp_rc rc;
		int lif;
		u16 vid = 0;
		u8 mode;
		u32 raw;

		if (!xgs_fp_capable(dev) || (dev->priv_flags & IFF_EBRIDGE))
			continue;
		lif = xgs_fp_lifindex(dev);
		if (lif < 0 || lif >= XGS_LIF_NONE) {
			st_skipped++;
			continue;
		}
		if (is_vlan_dev(dev))
			vid = vlan_dev_vlan_id(dev) & 0xfff;
		mode = lm_desired_mode(dev);
		lm_fill(&cfg, dev, lif, vid, mode);
		memcpy(&raw, &cfg.index, sizeof(raw));

		s = lm_find(dev->ifindex, false);
		if (s && s->index_raw == raw && s->mode == mode && !s->fail)
			continue;

		if (dry_run) {
			npu_vinfo("lifmode: [dry] %s lif %d.%u -> %s\n", dev->name, lif, vid, mode_name(mode));
			continue;
		}
		rcu_read_lock();
		cb = rcu_dereference(sp2fp_cb_ptr);
		if (!cb || !cb->sp2fp_update_lif) {
			rcu_read_unlock();
			st_noapi++;
			fails++;
			break;			/* usfp_firewall not loaded */
		}
		rc = cb->sp2fp_update_lif(&cfg, mask);
		rcu_read_unlock();

		s = lm_find(dev->ifindex, true);
		if (rc == SP2FP_RC_NO_ERROR) {
			st_update++;
			if (s) {
				s->index_raw = raw;
				s->mode = mode;
				s->fail = 0;
				strscpy(s->name, dev->name, IFNAMSIZ);
			}
			pr_info("lifmode: %s lif %d.%u fwd_mode -> %s (mask 0x%x)\n",
				dev->name, lif, vid, mode_name(mode), mask);
		} else {
			st_update_err++;
			fails++;
			if (s) {
				s->index_raw = raw;
				s->mode = mode;
				if (s->fail < 255)
					s->fail++;
				strscpy(s->name, dev->name, IFNAMSIZ);
			}
			pr_warn("lifmode: %s lif %d.%u fwd_mode %s: sp2fp_update_lif rc=%d\n",
				dev->name, lif, vid, mode_name(mode), rc);
		}
	}
	mutex_unlock(&lm_mutex);
	rtnl_unlock();
	return fails;
}

static void lm_work_fn(struct work_struct *w)
{
	if (lm_sync() && lm_retry < 3) {
		lm_retry++;
		schedule_delayed_work(&lm_work, msecs_to_jiffies(2000));
	}
}

static void lm_kick(unsigned int delay_ms)
{
	lm_retry = 0;
	mod_delayed_work(system_wq, &lm_work, msecs_to_jiffies(delay_ms));
}

static int lm_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_CHANGEUPPER:
		st_events++;
		if (READ_ONCE(enable))
			lm_kick(READ_ONCE(debounce_ms));
		break;
	case NETDEV_UP:
	case NETDEV_CHANGE:
		/* sp2fp pushes the LIF mode itself on UP/CHANGE; its choice differs from
		 * lm_desired_mode only for bond members and devices under a macvlan */
		if (!xgs_fp_capable(dev) ||
		    (!((dev->priv_flags & IFF_BONDING) && (dev->flags & IFF_SLAVE)) && !lm_macvlan_under(dev)))
			break;
		fallthrough;
	case NETDEV_REGISTER:
	case NETDEV_UNREGISTER:
		lm_forget(dev->ifindex);
		if (READ_ONCE(enable))
			lm_kick(READ_ONCE(debounce_ms));
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block lm_netdev_nb = { .notifier_call = lm_netdev_event };

/* resync: writing 1 forgets the records and pushes everything at once */
static int lm_resync_set(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret = kstrtobool(val, &v);

	if (ret)
		return ret;
	if (v) {
		mutex_lock(&lm_mutex);
		memset(lm_slots, 0, sizeof(lm_slots));
		mutex_unlock(&lm_mutex);
		lm_kick(0);
	}
	return 0;
}
static const struct kernel_param_ops lm_resync_ops = { .set = lm_resync_set, .get = NULL };
module_param_cb(resync, &lm_resync_ops, NULL, 0200);
MODULE_PARM_DESC(resync, "write 1: forget pushed state and push every device again");

/* state: pushed records "name lif.vid mode [fail=N]", one per line */
static int lm_state_get(char *buf, const struct kernel_param *kp)
{
	int i, n = 0;

	mutex_lock(&lm_mutex);
	for (i = 0; i < LM_SLOTS && n < PAGE_SIZE - 64; i++) {
		const struct lm_slot *s = &lm_slots[i];
		struct lif_index idx;

		if (!s->ifindex)
			continue;
		memcpy(&idx, &s->index_raw, sizeof(idx));
		n += scnprintf(buf + n, PAGE_SIZE - n, "%s %u.%u %s%s\n", s->name,
			       idx.port_id, idx.vlan_id, mode_name(s->mode), s->fail ? " fail" : "");
	}
	mutex_unlock(&lm_mutex);
	return n;
}
static const struct kernel_param_ops lm_state_ops = { .set = NULL, .get = lm_state_get };
module_param_cb(state, &lm_state_ops, NULL, 0444);
MODULE_PARM_DESC(state, "pushed LIF modes: <dev> <lif>.<vid> <mode>");

static int __init xgs_lifmode_init(void)
{
	struct net_device *dev;
	int ports = 0, ret;

	/* layouts of the vendor kernel, sp2fp and usfp_main */
	BUILD_BUG_ON(sizeof(struct net_device) != XGS_NDEV_SIZE);
	BUILD_BUG_ON(offsetof(struct net_device, flags) != 0xc0);
	BUILD_BUG_ON(offsetof(struct net_device, priv_flags) != 0xc8);
	BUILD_BUG_ON(offsetof(struct net_device, mtu) != 0xe8);
	BUILD_BUG_ON(offsetof(struct net_device, dev_addrs) != 0x2a8);
	BUILD_BUG_ON(offsetof(struct netdev_hw_addr, addr) != 0x28);
	BUILD_BUG_ON(offsetof(struct vlan_dev_priv, vlan_id) != 0xaa);
	BUILD_BUG_ON(offsetof(struct sp2fp_cb_api, sp2fp_update_lif) != 0x68);
	BUILD_BUG_ON(sizeof(struct fp_lif_config) != 16);
	BUILD_BUG_ON(offsetof(struct fp_lif_config, lif_info) != 4);
	BUILD_BUG_ON(offsetof(struct fp_lif_config, lif_info.mtu) != 0xa);
	BUILD_BUG_ON(IFF_EBRIDGE != 0x2 || IFF_BRIDGE_PORT != 0x200 || IFF_BONDING != 0x4 || IFF_SLAVE != 0x800);
	BUILD_BUG_ON(LIF_M_FWD != 0x4 || LIF_FWD_MODE_L2 != 1 || LIF_FWD_MODE_L3 != 2);

	/* run-time self-check of the bit layout (index: vlan bits 0-11, port bits 12-18; fwd_mode in the
	 * low 2 bits of cfg+0xc) */
	{
		struct fp_lif_config t;
		u32 raw;

		memset(&t, 0, sizeof(t));
		t.index.port_id = 0x55;
		t.index.vlan_id = 0xabc;
		t.lif_info.fwd_mode = LIF_FWD_MODE_L3;
		t.lif_info.admin_disabled = 1;
		memcpy(&raw, &t.index, 4);
		if (raw != ((0x55u << 12) | 0xabc) || ((u8 *)&t)[0xc] != (LIF_FWD_MODE_L3 | 0x4)) {
			npu_verr("lifmode: fp_lif_config bitfield layout mismatch (raw=%08x b=%02x)\n", raw, ((u8 *)&t)[0xc]);
			return -EINVAL;
		}
	}
	/* dev_addr must point at the first dev_addrs entry (dev_addr_init) */
	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		const struct netdev_hw_addr *ha = list_first_entry(&dev->dev_addrs.list, struct netdev_hw_addr, list);

		if (dev->type != ARPHRD_ETHER || strncmp(dev->name, "Port", 4) || strchr(dev->name, '.'))
			continue;
		if (xgs_dev_addr(dev) != ha->addr ||
		    (xgs_fp_capable(dev) && (xgs_fp_lifindex(dev) < 0 || xgs_fp_lifindex(dev) >= XGS_LIF_NONE))) {
			rcu_read_unlock();
			npu_verr("lifmode: ABI self-check failed on %s\n", dev->name);
			return -EINVAL;
		}
		ports++;
	}
	rcu_read_unlock();
	if (!ports) {
		npu_verr("lifmode: no PortN device, refusing to load\n");
		return -ENODEV;
	}

	INIT_DELAYED_WORK(&lm_work, lm_work_fn);
	ret = register_netdevice_notifier(&lm_netdev_nb);
	if (ret)
		return ret;
	pr_info("lifmode: loaded (%d PortN checked, mask 0x%x, sync_on_load=%d)\n", ports, update_mask, sync_on_load);
	if (sync_on_load)
		lm_kick(0);
	return 0;
}

static void __exit xgs_lifmode_exit(void)
{
	unregister_netdevice_notifier(&lm_netdev_nb);
	cancel_delayed_work_sync(&lm_work);
	/* Existing forwarding remains until the vendor or a restarted owner updates it. */
}

module_init(xgs_lifmode_init);
module_exit(xgs_lifmode_exit);

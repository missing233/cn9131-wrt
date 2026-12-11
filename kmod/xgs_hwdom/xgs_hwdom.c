// SPDX-License-Identifier: GPL-2.0
/* hwdom: switchdev hardware domains for bridge ports. Frames from a port in a domain get
 * offload_fwd_mark, so the bridge does not forward chip-forwarded frames back into the domain. */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/bitops.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/if_bridge.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#include <linux/if_vlan.h>
#include <linux/inet.h>
#include <net/net_namespace.h>

#define HWG_PTON4(s, out) in4_pton(s, -1, out, -1, NULL)
#define HWG_PTON6(s, out) in6_pton(s, -1, out, -1, NULL)
#include "hwdom_guard.h"
#include "hwdom_pair.h"

/* struct offsets in the vendor 6.6.116 kernel and bridge.ko */
#define V_NDEV_RX_HANDLER_DATA	0x350	/* net_device.rx_handler_data (+8: vendor dsa_ptr) */
#define V_NBP_BR		0x000	/* net_bridge_port.br */
#define V_NBP_DEV		0x008	/* net_bridge_port.dev */
#define V_NBP_HWDOM		0x248	/* net_bridge_port.hwdom */
#define V_BR_DEV		0x010	/* net_bridge.dev */
#define V_BR_BUSY_HWDOMS	0x698	/* net_bridge.busy_hwdoms, atomic bitops */
#define V_SKB_FLAGS_BYTE	0x083	/* sk_buff bitfield byte holding offload_fwd_mark */
#define V_SKB_OFFLOAD_FWD_MARK	0x04	/* offload_fwd_mark = bit 2 */
#define V_HWDOM_MAX		64	/* BR_HWDOM_MAX = BITS_PER_LONG */

struct hw_member {
	struct list_head list;		/* RCU list, read by the hook */
	struct rcu_head rcu;
	char name[IFNAMSIZ];
	u16 vid;			/* chip VLAN (same bridge and vid share an hwdom) */
	struct net_device *dev;		/* resolved device, no reference (cleared on UNREGISTER) */
	void *nbp;			/* net_bridge_port at activation */
	void *br;			/* net_bridge at activation */
	int hwdom;			/* 0 = inactive */
};

struct hwdom_slot {
	struct list_head list;
	void *br;
	u16 vid;
	int hwdom;
	int refs;
};

static LIST_HEAD(members);		/* written under cfg_lock, read under RCU */
static LIST_HEAD(slots);		/* protected by cfg_lock */
static DEFINE_MUTEX(cfg_lock);
static bool initialized;

static bool enable = true;
module_param(enable, bool, 0644);
MODULE_PARM_DESC(enable, "1 = set offload_fwd_mark on frames from hardware-domain ports (hwdom assignment is not affected)");

static unsigned long stat_frames;	/* bridge ingress frames seen by the hook */
static unsigned long stat_marked;	/* frames marked offload_fwd_mark */
static unsigned long stat_stale;	/* listed but the port's hwdom is 0 (port re-joined etc.), not marked */
module_param(stat_frames, ulong, 0444);
module_param(stat_marked, ulong, 0444);
module_param(stat_stale, ulong, 0444);

struct guard_table {
	struct rcu_head rcu;
	int n;
	char *text;			/* the list as written, read back by its writer */
	struct hwdom_guard g[];
};
static struct guard_table __rcu *guards;	/* NULL = none */
static unsigned long stat_guarded;	/* frames of a guard prefix, left unmarked */
module_param(stat_guarded, ulong, 0444);

static inline void *ndev_nbp(const struct net_device *dev)
{
	return *(void **)((const char *)dev + V_NDEV_RX_HANDLER_DATA);
}
static inline void *nbp_br(const void *nbp) { return *(void **)((const char *)nbp + V_NBP_BR); }
static inline struct net_device *nbp_dev(const void *nbp)
{
	return *(struct net_device **)((const char *)nbp + V_NBP_DEV);
}
static inline int *nbp_hwdom_ptr(void *nbp) { return (int *)((char *)nbp + V_NBP_HWDOM); }
static inline struct net_device *br_dev(const void *br)
{
	return *(struct net_device **)((const char *)br + V_BR_DEV);
}
static inline unsigned long *br_busy_hwdoms(void *br)
{
	return (unsigned long *)((char *)br + V_BR_BUSY_HWDOMS);
}

/* dev must be a bridge port whose rx_handler_data points at its net_bridge_port: p->dev == dev and
 * p->br->dev is dev's master. A wrong offset almost always fails here. */
static void *validated_nbp(struct net_device *dev)
{
	struct net_device *master, *bdev;
	void *nbp, *br;

	ASSERT_RTNL();
	if (!netif_is_bridge_port(dev))
		return NULL;
	master = netdev_master_upper_dev_get(dev);
	if (!master || !netif_is_bridge_master(master))
		return NULL;
	nbp = ndev_nbp(dev);
	if (!nbp)
		return NULL;
	if (nbp_dev(nbp) != dev)
		return NULL;
	br = nbp_br(nbp);
	if (!br)
		return NULL;
	bdev = br_dev(br);
	if (bdev != master || br != netdev_priv(master))
		return NULL;
	return nbp;
}

static struct hwdom_slot *slot_find(void *br, u16 vid)
{
	struct hwdom_slot *s;

	list_for_each_entry(s, &slots, list)
		if (s->br == br && s->vid == vid)
			return s;
	return NULL;
}

static int slot_get(void *br, u16 vid)
{
	struct hwdom_slot *s = slot_find(br, vid);
	unsigned long *busy;
	int hwdom;

	if (s) {
		s->refs++;
		return s->hwdom;
	}
	busy = br_busy_hwdoms(br);
	hwdom = find_next_zero_bit(busy, V_HWDOM_MAX, 1);
	if (hwdom >= V_HWDOM_MAX)
		return -EBUSY;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	set_bit(hwdom, busy);
	s->br = br;
	s->vid = vid;
	s->hwdom = hwdom;
	s->refs = 1;
	list_add(&s->list, &slots);
	return hwdom;
}

static void slot_put(void *br, u16 vid, bool br_alive)
{
	struct hwdom_slot *s = slot_find(br, vid);

	if (!s)
		return;
	if (--s->refs > 0)
		return;
	if (br_alive)
		clear_bit(s->hwdom, br_busy_hwdoms(br));
	list_del(&s->list);
	kfree(s);
}

static void member_deactivate(struct hw_member *e, bool br_alive)
{
	if (!e->hwdom)
		return;
	if (br_alive && e->dev && netif_is_bridge_port(e->dev) && ndev_nbp(e->dev) == e->nbp)
		WRITE_ONCE(*nbp_hwdom_ptr(e->nbp), 0);
#ifdef XGS_VERBOSE
	pr_info("hwdom: %s vid %u hwdom %d withdrawn\n", e->name, e->vid, e->hwdom);
#else
	pr_info("hwdom: %s hwdom %d withdrawn\n", e->name, e->hwdom);	/* the chip VLAN is internal */
#endif
	slot_put(e->br, e->vid, br_alive);
	e->hwdom = 0;
	e->nbp = NULL;
	e->br = NULL;
}

static void member_activate(struct hw_member *e)
{
	struct net_device *dev;
	void *nbp;
	int hwdom, cur;

	ASSERT_RTNL();
	if (e->hwdom)
		return;
	dev = __dev_get_by_name(&init_net, e->name);
	e->dev = dev;
	if (!dev)
		return;
	nbp = validated_nbp(dev);
	if (!nbp)
		return;
	cur = READ_ONCE(*nbp_hwdom_ptr(nbp));
	if (cur) {
		pr_warn("hwdom: %s already has hwdom %d (not set by this module), left alone\n", e->name, cur);
		return;
	}
	hwdom = slot_get(nbp_br(nbp), e->vid);
	if (hwdom < 0) {
		pr_warn("hwdom: %s hwdom allocation failed (%d)\n", e->name, hwdom);
		return;
	}
	e->nbp = nbp;
	e->br = nbp_br(nbp);
	e->hwdom = hwdom;
	/* build the local records before going live; the hook uses the port's live hwdom */
	smp_wmb();
	WRITE_ONCE(*nbp_hwdom_ptr(nbp), hwdom);
#ifdef XGS_VERBOSE
	pr_info("hwdom: %s vid %u -> bridge %s hwdom %d\n", e->name, e->vid,
		netdev_name(br_dev(e->br)), hwdom);
#else
	pr_info("hwdom: %s -> bridge %s hwdom %d\n", e->name, netdev_name(br_dev(e->br)), hwdom);
#endif
	/* after the port is live: a connection judged before it is judged again */
	if (hwd_joined_pair(slot_find(e->br, e->vid)->refs))
		npu_ruleev_refresh();
}

static void apply_all(void)
{
	struct hw_member *e;

	ASSERT_RTNL();
	lockdep_assert_held(&cfg_lock);
	list_for_each_entry(e, &members, list)
		member_activate(e);
}

/* The chip traps a guard's frames by the EtherType and address bytes of the untagged frame as the
 * member device delivers it; the same bytes decide here. */
static bool guarded(const struct sk_buff *skb, const struct hw_member *e)
{
	const struct guard_table *t = rcu_dereference(guards);
	unsigned char buf[40];
	const unsigned char *l3;
	int v6, len;

	if (!t || skb_vlan_tag_present(skb))
		return false;
	if (skb->protocol == htons(ETH_P_IP))
		v6 = 0;
	else if (skb->protocol == htons(ETH_P_IPV6))
		v6 = 1;
	else
		return false;
	len = v6 ? 40 : 20;
	l3 = skb_header_pointer(skb, 0, len, buf);
	if (!l3)
		return false;
	return hwg_match(t->g, t->n, netdev_name(br_dev(e->br)), v6, l3, len);
}

static unsigned int xgs_hwdom_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	const struct net_device *in = state->in;
	struct hw_member *e;

	stat_frames++;
	if (!READ_ONCE(enable) || !in)
		return NF_ACCEPT;
	list_for_each_entry_rcu(e, &members, list) {
		if (e->dev != in)
			continue;
		if (!e->hwdom)
			break;
		/* the live value counts: a port that re-joins gets a new net_bridge_port (hwdom 0) */
		if (ndev_nbp(in) != e->nbp || !READ_ONCE(*nbp_hwdom_ptr(e->nbp))) {
			stat_stale++;
			break;
		}
		if (unlikely(rcu_access_pointer(guards)) && guarded(skb, e)) {
			stat_guarded++;
			break;
		}
		((u8 *)skb)[V_SKB_FLAGS_BYTE] |= V_SKB_OFFLOAD_FWD_MARK;
		stat_marked++;
		break;
	}
	return NF_ACCEPT;
}

/* rcu held: the hwdom dev forwards in now, 0 = none (the hook's lookup) */
static int live_hwdom(const struct net_device *dev)
{
	const struct hw_member *e;

	list_for_each_entry_rcu(e, &members, list)
		if (e->dev == dev)
			return e->hwdom && ndev_nbp(dev) == e->nbp ? READ_ONCE(*nbp_hwdom_ptr(e->nbp)) : 0;
	return 0;
}

bool npu_hwdom_pair(const struct net_device *in, const struct net_device *out)
{
	return hwd_same_domain(live_hwdom(in), live_hwdom(out));
}

static const struct nf_hook_ops xgs_hwdom_ops = {
	.hook		= xgs_hwdom_hook,
	.pf		= NFPROTO_BRIDGE,
	.hooknum	= NF_BR_PRE_ROUTING,
	.priority	= NF_BR_PRI_FIRST + 1,	/* before br_netfilter/ebtables */
};

static int xgs_hwdom_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct netdev_notifier_changeupper_info *cu;
	struct hw_member *e;

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	mutex_lock(&cfg_lock);
	switch (event) {
	case NETDEV_CHANGEUPPER:
		cu = ptr;
		if (!netif_is_bridge_master(cu->upper_dev))
			break;
		list_for_each_entry(e, &members, list) {
			if (strcmp(e->name, netdev_name(dev)))
				continue;
			if (cu->linking)
				member_activate(e);
			else
				member_deactivate(e, true);
		}
		break;
	case NETDEV_UNREGISTER:
		if (netif_is_bridge_master(dev)) {
			/* members already left through CHANGEUPPER; only clear records pointing at this bridge */
			list_for_each_entry(e, &members, list)
				if (e->br == netdev_priv(dev))
					member_deactivate(e, false);
			break;
		}
		list_for_each_entry(e, &members, list)
			if (e->dev == dev) {
				member_deactivate(e, true);
				e->dev = NULL;
			}
		break;
	case NETDEV_REGISTER:
	case NETDEV_CHANGENAME:
		list_for_each_entry(e, &members, list) {
			if (e->dev == dev && strcmp(e->name, netdev_name(dev))) {
				member_deactivate(e, true);
				e->dev = NULL;
			}
		}
		apply_all();
		break;
	}
	mutex_unlock(&cfg_lock);
	return NOTIFY_DONE;
}

static struct notifier_block xgs_hwdom_nb = {
	.notifier_call = xgs_hwdom_netdev_event,
};

/* members parameter: "Port1:1,Port2:1,Port3.100:100" (empty clears) */
static void members_free_rcu(struct rcu_head *head)
{
	kfree(container_of(head, struct hw_member, rcu));
}

static int parse_members(const char *val, struct list_head *out)
{
	char *buf, *s, *tok;
	int n = 0;

	buf = kstrdup(val, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	s = strim(buf);
	while ((tok = strsep(&s, ", \n")) != NULL) {
		struct hw_member *e;
		char *colon;
		u16 vid;

		if (!*tok)
			continue;
		colon = strchr(tok, ':');
		if (!colon || colon == tok || colon - tok >= IFNAMSIZ ||
		    kstrtou16(colon + 1, 10, &vid) || vid < 1 || vid > 4094) {
			kfree(buf);
			return -EINVAL;
		}
		e = kzalloc(sizeof(*e), GFP_KERNEL);
		if (!e) {
			kfree(buf);
			return -ENOMEM;
		}
		memcpy(e->name, tok, colon - tok);
		e->vid = vid;
		list_add_tail(&e->list, out);
		n++;
	}
	kfree(buf);
	return n;
}

static int members_set(const char *val, const struct kernel_param *kp)
{
	LIST_HEAD(fresh);
	struct hw_member *e, *tmp, *old;
	int n;

	n = parse_members(val, &fresh);
	if (n < 0)
		goto err;

	rtnl_lock();
	mutex_lock(&cfg_lock);
	list_for_each_entry_safe(old, tmp, &members, list) {
		bool keep = false;

		list_for_each_entry(e, &fresh, list)
			if (!strcmp(e->name, old->name) && e->vid == old->vid) {
				keep = true;
				break;
			}
		if (keep)
			continue;
		member_deactivate(old, true);
		list_del_rcu(&old->list);
		call_rcu(&old->rcu, members_free_rcu);
	}
	list_for_each_entry_safe(e, tmp, &fresh, list) {
		bool dup = false;

		list_for_each_entry(old, &members, list)
			if (!strcmp(e->name, old->name) && e->vid == old->vid) {
				dup = true;
				break;
			}
		list_del(&e->list);
		if (dup) {
			kfree(e);
			continue;
		}
		list_add_tail_rcu(&e->list, &members);
	}
	if (initialized)
		apply_all();
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
	return 0;
err:
	list_for_each_entry_safe(e, tmp, &fresh, list) {
		list_del(&e->list);
		kfree(e);
	}
	return n;
}

static int members_get(char *buf, const struct kernel_param *kp)
{
	struct hw_member *e;
	int len = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(e, &members, list)
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%s:%u(hwdom %d)",
				 len ? "," : "", e->name, e->vid, e->hwdom);
	rcu_read_unlock();
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static const struct kernel_param_ops members_ops = {
	.set = members_set,
	.get = members_get,
};
module_param_cb(members, &members_ops, NULL, 0644);
MODULE_PARM_DESC(members, "hardware-domain members: bridge port device:chip VLAN, comma separated, e.g. Port1:1,Port2:1,Port3.100:100");

/* guards parameter: the whole list at once, read back as written (empty clears) */
static void guards_free(struct guard_table *t)
{
	if (t)
		kfree(t->text);
	kfree(t);
}

static void guards_free_rcu(struct rcu_head *head)
{
	guards_free(container_of(head, struct guard_table, rcu));
}

static void guards_replace(struct guard_table *t)
{
	struct guard_table *old;

	mutex_lock(&cfg_lock);
	old = rcu_dereference_protected(guards, lockdep_is_held(&cfg_lock));
	rcu_assign_pointer(guards, t);
	mutex_unlock(&cfg_lock);
	if (old)
		call_rcu(&old->rcu, guards_free_rcu);
}

static int guards_set(const char *val, const struct kernel_param *kp)
{
	struct guard_table *t;
	size_t len = strlen(val);
	char *copy;
	int n;

	while (len && val[len - 1] == '\n')
		len--;
	t = kzalloc(struct_size(t, g, HWG_MAX), GFP_KERNEL);
	copy = kstrndup(val, len, GFP_KERNEL);
	if (t)
		t->text = kstrndup(val, len, GFP_KERNEL);
	if (!t || !copy || !t->text) {
		n = -ENOMEM;
	} else {
		n = hwg_parse(copy, t->g);
		t->n = n;
	}
	kfree(copy);
	if (n <= 0) {
		guards_free(t);
		if (n < 0)
			return n;
		t = NULL;
	}
	guards_replace(t);
	return 0;
}

static int guards_get(char *buf, const struct kernel_param *kp)
{
	const struct guard_table *t;
	int len;

	rcu_read_lock();
	t = rcu_dereference(guards);
	len = scnprintf(buf, PAGE_SIZE, "%s\n", t ? t->text : "");
	rcu_read_unlock();
	return len;
}

static const struct kernel_param_ops guards_ops = {
	.set = guards_set,
	.get = guards_get,
};
module_param_cb(guards, &guards_ops, NULL, 0644);
MODULE_PARM_DESC(guards, "prefixes the switch chip traps to the CPU, one per line: <bridge> <4|6><s|d> <address>/<length>; their frames are not marked");

static int abi_selfcheck(void)
{
	struct net_device *dev;
	struct sk_buff *skb;
	int ports = 0;

	/* compile-time cross-check of headers and vendor offsets */
	BUILD_BUG_ON(offsetof(struct sk_buff, dev) != 0x10);
	BUILD_BUG_ON(offsetof(struct net_device, priv_flags) != 0xc8);	/* checked by brnh */
	BUILD_BUG_ON(sizeof(struct net_device) != 0x940);

	/* skb bitfield byte: set offload_fwd_mark with this tree's header and check it lands at the vendor
	 * position */
	skb = alloc_skb(64, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	skb->offload_fwd_mark = 1;
	if ((((u8 *)skb)[V_SKB_FLAGS_BYTE] & V_SKB_OFFLOAD_FWD_MARK) == 0)
		pr_warn("hwdom: offload_fwd_mark in this tree's headers differs from the vendor 0x83/bit2, using the vendor offset\n");
	kfree_skb(skb);

	/* existing bridge ports: rx_handler_data -> net_bridge_port -> dev/br must agree, and every hwdom
	 * must be 0 */
	rtnl_lock();
	for_each_netdev(&init_net, dev) {
		void *nbp;

		if (!netif_is_bridge_port(dev))
			continue;
		ports++;
		nbp = validated_nbp(dev);
		if (!nbp) {
			npu_verr("hwdom: bridge port %s: net_bridge_port self-check failed (offset mismatch?), not loading\n",
			       netdev_name(dev));
			rtnl_unlock();
			return -EINVAL;
		}
		if (READ_ONCE(*nbp_hwdom_ptr(nbp)) != 0) {
			npu_verr("hwdom: bridge port %s has hwdom=%d (no other switchdev driver here, offset suspect), not loading\n",
			       netdev_name(dev), *nbp_hwdom_ptr(nbp));
			rtnl_unlock();
			return -EINVAL;
		}
		if (*br_busy_hwdoms(nbp_br(nbp)) != 0) {
			npu_verr("hwdom: bridge %s has busy_hwdoms=%#lx, not loading\n",
			       netdev_name(br_dev(nbp_br(nbp))), *br_busy_hwdoms(nbp_br(nbp)));
			rtnl_unlock();
			return -EINVAL;
		}
	}
	rtnl_unlock();
	npu_vinfo("hwdom: ABI self-check passed (%d bridge ports)\n", ports);
	return 0;
}

static int __init xgs_hwdom_init(void)
{
	int err;

	err = abi_selfcheck();
	if (err)
		return err;
	err = nf_register_net_hooks(&init_net, &xgs_hwdom_ops, 1);
	if (err)
		return err;
	err = register_netdevice_notifier(&xgs_hwdom_nb);
	if (err) {
		nf_unregister_net_hooks(&init_net, &xgs_hwdom_ops, 1);
		return err;
	}
	rtnl_lock();
	mutex_lock(&cfg_lock);
	initialized = true;
	apply_all();
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
	pr_info("hwdom: loaded (enable=%d)\n", enable);
	return 0;
}

static void __exit xgs_hwdom_exit(void)
{
	struct hw_member *e, *tmp;

	unregister_netdevice_notifier(&xgs_hwdom_nb);
	nf_unregister_net_hooks(&init_net, &xgs_hwdom_ops, 1);
	rtnl_lock();
	mutex_lock(&cfg_lock);
	list_for_each_entry_safe(e, tmp, &members, list) {
		member_deactivate(e, true);
		list_del_rcu(&e->list);
		call_rcu(&e->rcu, members_free_rcu);
	}
	initialized = false;
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
	guards_replace(NULL);
	rcu_barrier();
	pr_info("hwdom: unloaded\n");
}

module_init(xgs_hwdom_init);
module_exit(xgs_hwdom_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("XGS136: bridge hwdom + offload_fwd_mark for ASIC hardware-forwarded ports");

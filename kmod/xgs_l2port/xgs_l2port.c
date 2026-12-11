// SPDX-License-Identifier: GPL-2.0
/* l2port: x86-side port roles (hwonly, protected, bpdu_filter, boot) applied with netfilter hooks.
 * A kprobe on switchdev_port_attr_set reports ports leaving forwarding via /proc/npu/l2port_stp. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/if_bridge.h>
#include <linux/netfilter.h>
#include <linux/netfilter_netdev.h>
#include <linux/netfilter_bridge.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <net/net_namespace.h>
#include <net/switchdev.h>
#ifdef NPU_SUB
#include "../npu/npu_core.h"
#endif
#include "xgs_l2port_verdict.h"

struct l2p_set {
	struct rcu_head rcu;
	struct l2port_set s;
};

enum l2p_kind { L2P_HWONLY, L2P_PROTECTED, L2P_BPDU };

struct l2p_port {
	struct list_head list;		/* RCU list, hooks read it */
	struct rcu_head rcu;
	enum l2p_kind kind;
	char name[IFNAMSIZ];
	struct l2p_set __rcu *set;	/* hwonly only; replaced whole when the table changes */
	struct net_device *dev;		/* resolved device, no reference held (cleared on UNREGISTER) */
	struct nf_hook_ops in_ops, eg_ops;
	bool hooked;			/* hwonly: both netdev hooks, bpdu_filter: the egress hook, registered on dev */
};

static LIST_HEAD(hwonly);
static LIST_HEAD(protected);
static LIST_HEAD(bpdu);
static DEFINE_MUTEX(cfg_lock);		/* writers; hooks read under RCU */
static bool loaded;

static bool boot = true;
module_param(boot, bool, 0644);
MODULE_PARM_DESC(boot, "Y=drop tagged frames from raw front ports in non-VLAN-filtering bridges (until the first chip plan)");

static unsigned long rx_drop, tx_drop, fwd_drop, boot_drop, bpdu_drop, hooked_ports;
module_param(rx_drop, ulong, 0444);
module_param(tx_drop, ulong, 0444);
module_param(fwd_drop, ulong, 0444);
module_param(boot_drop, ulong, 0444);
module_param(bpdu_drop, ulong, 0444);
module_param(hooked_ports, ulong, 0444);
MODULE_PARM_DESC(hooked_ports, "ports with netdev hooks registered (hwonly and bpdu_filter)");

static const unsigned char *l2p_da(const struct sk_buff *skb)
{
	if (!skb_mac_header_was_set(skb) || skb_mac_header(skb) + ETH_HLEN > skb_tail_pointer(skb))
		return NULL;
	return eth_hdr(skb)->h_dest;
}

static unsigned int l2p_vid(const struct sk_buff *skb)
{
	u8 buf[2];
	const u8 *tci = skb_header_pointer(skb, skb_mac_offset(skb) + ETH_HLEN, sizeof(buf), buf);

	return l2port_wire_vid(skb_vlan_tag_present(skb) ? ntohs(skb->vlan_proto) : 0, skb_vlan_tag_get(skb),
			       ntohs(eth_hdr(skb)->h_proto), tci);
}

/* the egress hook runs under rcu_read_lock_bh */
static const struct l2port_set *l2p_set_of(const struct l2p_port *e)
{
	return &rcu_dereference_check(e->set, rcu_read_lock_bh_held())->s;
}

static unsigned int l2p_hwonly_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const unsigned char *da = l2p_da(skb);

	if (!l2port_drop(l2p_set_of(priv), da ? l2p_vid(skb) : 0, da))
		return NF_ACCEPT;
	if (state->hook == NF_NETDEV_INGRESS)
		rx_drop++;
	else
		tx_drop++;
	return NF_DROP;
}

static unsigned int l2p_bpdu_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	if (!l2port_bpdu_tx_drop(l2p_da(skb)))
		return NF_ACCEPT;
	bpdu_drop++;
	/* stolen, not dropped: NF_DROP fails the sender's send with ENOBUFS and ustp logs every one */
	consume_skb(skb);
	return NF_STOLEN;
}

/* a VLAN sub-interface is its lower device for protection purposes */
static struct net_device *l2p_front(struct net_device *dev)
{
	struct list_head *iter;
	struct net_device *low;

	if (!is_vlan_dev(dev))
		return dev;
	iter = &dev->adj_list.lower;
	low = netdev_next_lower_dev_rcu(dev, &iter);
	return low ? low : dev;
}

static bool l2p_listed(const struct net_device *dev)
{
	const struct l2p_port *e;

	list_for_each_entry_rcu(e, &protected, list)
		if (e->dev == dev)
			return true;
	return false;
}

/* a bond is protected when one of its slaves is: the role is configured on front ports */
static bool l2p_protected(struct net_device *front)
{
	struct list_head *iter;
	struct net_device *low;

	if (!netif_is_bond_master(front))
		return l2p_listed(front);
	iter = &front->adj_list.lower;
	while ((low = netdev_next_lower_dev_rcu(front, &iter)))
		if (l2p_listed(low))
			return true;
	return false;
}

/* offloaded flows bypass the egress hook: true if dev's hooks would drop this VID */
bool npu_l2port_blocked(const struct net_device *dev, u16 vid)
{
	const struct l2p_port *e;
	bool hit = false;

	rcu_read_lock();
	list_for_each_entry_rcu(e, &hwonly, list)
		if (e->dev == dev) {
			hit = !l2port_vid_allowed(l2p_set_of(e), vid);
			break;
		}
	rcu_read_unlock();
	return hit;
}

static unsigned int l2p_forward_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct net_device *in, *out;

	if (!state->in || !state->out)
		return NF_ACCEPT;
	in = l2p_front(state->in);
	out = l2p_front(state->out);
	if (!l2port_fwd_drop(l2p_protected(in), l2p_protected(out), in == out))
		return NF_ACCEPT;
	fwd_drop++;
	return NF_DROP;
}

static unsigned int l2p_boot_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct net_device *in = state->in, *br;

	if (!READ_ONCE(boot) || !in)
		return NF_ACCEPT;
	br = netdev_master_upper_dev_get_rcu((struct net_device *)in);
	if (!l2port_boot_drop(true, l2port_is_raw_front(in->name), skb_vlan_tag_present(skb),
			      skb_vlan_tag_get_id(skb), br && br_vlan_enabled(br)))
		return NF_ACCEPT;
	boot_drop++;
	return NF_DROP;
}

static const struct nf_hook_ops l2p_bridge_ops[] = {
	{
		.hook		= l2p_forward_hook,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_FORWARD,
		.priority	= NF_BR_PRI_FIRST + 1,
	},
	{
		.hook		= l2p_boot_hook,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_PRE_ROUTING,
		.priority	= NF_BR_PRI_FIRST + 1,
	},
};

static void l2p_unhook(struct l2p_port *e)
{
	if (!e->hooked)
		return;
	if (e->kind == L2P_HWONLY)
		nf_unregister_net_hook(dev_net(e->dev), &e->in_ops);
	nf_unregister_net_hook(dev_net(e->dev), &e->eg_ops);
	e->hooked = false;
	hooked_ports--;
}

static void l2p_hook(struct l2p_port *e)
{
	int err = 0;

	if (e->hooked || !e->dev || e->kind == L2P_PROTECTED)
		return;
	e->in_ops = (struct nf_hook_ops){ .hook = l2p_hwonly_hook, .pf = NFPROTO_NETDEV, .hooknum = NF_NETDEV_INGRESS,
					  .priority = INT_MIN, .dev = e->dev, .priv = e };
	e->eg_ops = e->in_ops;
	e->eg_ops.hooknum = NF_NETDEV_EGRESS;
	if (e->kind == L2P_BPDU)
		e->eg_ops.hook = l2p_bpdu_hook;
	else
		err = nf_register_net_hook(dev_net(e->dev), &e->in_ops);
	if (!err) {
		err = nf_register_net_hook(dev_net(e->dev), &e->eg_ops);
		if (err && e->kind == L2P_HWONLY)
			nf_unregister_net_hook(dev_net(e->dev), &e->in_ops);
	}
	if (err) {
		pr_err("l2port: %s: netdev hooks failed (%d), port left unguarded\n", e->name, err);
		return;
	}
	e->hooked = true;
	hooked_ports++;
}

static void l2p_bind(struct l2p_port *e)
{
	ASSERT_RTNL();
	if (e->dev)
		return;
	e->dev = __dev_get_by_name(&init_net, e->name);
	l2p_hook(e);
}

static void l2p_unbind(struct l2p_port *e)
{
	l2p_unhook(e);
	e->dev = NULL;
}

static struct list_head *const l2p_lists[] = { &hwonly, &protected, &bpdu };

static void l2p_bind_all(void)
{
	struct l2p_port *e;
	int i;

	for (i = 0; i < ARRAY_SIZE(l2p_lists); i++)
		list_for_each_entry(e, l2p_lists[i], list)
			l2p_bind(e);
}

static int l2p_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct l2p_port *e;
	int i;

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;
	mutex_lock(&cfg_lock);
	switch (event) {
	case NETDEV_UNREGISTER:
		/* netdev-level hooks are not removed by the core when the device goes away */
		for (i = 0; i < ARRAY_SIZE(l2p_lists); i++)
			list_for_each_entry(e, l2p_lists[i], list)
				if (e->dev == dev)
					l2p_unbind(e);
		break;
	case NETDEV_CHANGENAME:
		for (i = 0; i < ARRAY_SIZE(l2p_lists); i++)
			list_for_each_entry(e, l2p_lists[i], list)
				if (e->dev == dev && strcmp(e->name, dev->name))
					l2p_unbind(e);
		fallthrough;
	case NETDEV_REGISTER:
		l2p_bind_all();
		break;
	}
	mutex_unlock(&cfg_lock);
	return NOTIFY_DONE;
}

static struct notifier_block l2p_nb = { .notifier_call = l2p_netdev_event };

static void l2p_free(struct l2p_port *e)
{
	kfree(rcu_dereference_protected(e->set, 1));
	kfree(e);
}

static void l2p_free_rcu(struct rcu_head *h)
{
	l2p_free(container_of(h, struct l2p_port, rcu));
}

static void l2p_free_list(struct list_head *l)
{
	struct l2p_port *e, *t;

	list_for_each_entry_safe(e, t, l, list) {
		list_del(&e->list);
		l2p_free(e);
	}
}

/* comma separated tokens, sorted by name, duplicates rejected */
static int l2p_parse(const char *val, enum l2p_kind kind, struct list_head *out)
{
	bool hw = kind == L2P_HWONLY;
	char *buf, *s, *tok;

	buf = kstrdup(val, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	s = strim(buf);
	while ((tok = strsep(&s, ",")) != NULL) {
		struct l2p_port *e, *p;
		struct l2p_set *set;
		int cmp = 1;

		tok = strim(tok);
		if (!*tok)
			continue;
		e = kzalloc(sizeof(*e), GFP_KERNEL);
		set = hw ? kzalloc(sizeof(*set), GFP_KERNEL) : NULL;
		if (!e || (hw && !set)) {
			kfree(set);
			kfree(e);
			kfree(buf);
			return -ENOMEM;
		}
		e->kind = kind;
		RCU_INIT_POINTER(e->set, set);
		if (l2port_parse_token(tok, strlen(tok), e->name, hw ? &set->s : NULL)) {
			l2p_free(e);
			kfree(buf);
			return -EINVAL;
		}
		list_for_each_entry(p, out, list) {
			cmp = strcmp(e->name, p->name);
			if (cmp <= 0)
				break;
		}
		if (cmp == 0) {
			l2p_free(e);
			kfree(buf);
			return -EINVAL;
		}
		/* p is the first entry sorting after name, or the list head */
		list_add_tail(&e->list, &p->list == out ? out : &p->list);
	}
	kfree(buf);
	return 0;
}

static int l2p_format(char *buf, size_t sz, const struct l2p_port *e)
{
	if (e->kind == L2P_HWONLY)
		return l2port_format(buf, sz, e->name, &rcu_dereference_check(e->set, lockdep_is_held(&cfg_lock))->s);
	return scnprintf(buf, sz, "%s", e->name);
}

static void l2p_log(void)
{
	struct l2p_port *e;
	char t[3][256] = { "", "", "" };
	size_t n;
	int i;

	for (i = 0; i < ARRAY_SIZE(l2p_lists); i++) {
		n = 0;
		list_for_each_entry(e, l2p_lists[i], list) {
			n += scnprintf(t[i] + n, sizeof(t[i]) - n, "%s", n ? "," : "");
			n += l2p_format(t[i] + n, sizeof(t[i]) - n, e);
		}
	}
	pr_info("l2port: hwonly=%s protected=%s bpdu_filter=%s boot=%c\n", t[0], t[1], t[2], READ_ONCE(boot) ? 'Y' : 'N');
}

/* replace the whole table: entries present in both keep their binding, only the VID set changes */
static int l2p_set(const char *val, struct list_head *cur, enum l2p_kind kind)
{
	LIST_HEAD(fresh);
	struct l2p_port *e, *t, *old;
	int err;

	err = l2p_parse(val, kind, &fresh);
	if (err) {
		l2p_free_list(&fresh);
		return err;
	}
	rtnl_lock();
	mutex_lock(&cfg_lock);
	list_for_each_entry_safe(old, t, cur, list) {
		bool keep = false;

		list_for_each_entry(e, &fresh, list)
			if (!strcmp(e->name, old->name)) {
				keep = true;
				break;
			}
		if (keep)
			continue;
		l2p_unbind(old);
		list_del_rcu(&old->list);
		call_rcu(&old->rcu, l2p_free_rcu);
	}
	list_for_each_entry_safe(e, t, &fresh, list) {
		bool dup = false;

		list_for_each_entry(old, cur, list)
			if (!strcmp(e->name, old->name)) {
				if (kind == L2P_HWONLY) {
					struct l2p_set *was = rcu_replace_pointer(old->set, rcu_dereference_protected(e->set, 1),
										  lockdep_is_held(&cfg_lock));

					RCU_INIT_POINTER(e->set, NULL);
					kfree_rcu(was, rcu);
				}
				dup = true;
				break;
			}
		list_del(&e->list);
		if (dup) {
			kfree(e);
			continue;
		}
		/* keep the table sorted by name, as l2p_parse does: readers get it back as written */
		list_for_each_entry(old, cur, list)
			if (strcmp(old->name, e->name) > 0)
				break;
		list_add_tail_rcu(&e->list, &old->list);
		if (loaded)
			l2p_bind(e);
	}
	l2p_log();
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
#ifdef NPU_SUB
	/* NPU-forwarded bridged flows must see the new port roles on their next packet (BPDUs are never offloaded) */
	if (kind != L2P_BPDU)
		npu_ruleev_refresh();
#endif
	return 0;
}

static int l2p_get(char *buf, struct list_head *cur)
{
	struct l2p_port *e;
	int len = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(e, cur, list) {
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s", len ? "," : "");
		len += l2p_format(buf + len, PAGE_SIZE - len, e);
	}
	rcu_read_unlock();
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static int hwonly_set(const char *val, const struct kernel_param *kp) { return l2p_set(val, &hwonly, L2P_HWONLY); }
static int hwonly_get(char *buf, const struct kernel_param *kp) { return l2p_get(buf, &hwonly); }
static int protected_set(const char *val, const struct kernel_param *kp) { return l2p_set(val, &protected, L2P_PROTECTED); }
static int protected_get(char *buf, const struct kernel_param *kp) { return l2p_get(buf, &protected); }
static int bpdu_set(const char *val, const struct kernel_param *kp) { return l2p_set(val, &bpdu, L2P_BPDU); }
static int bpdu_get(char *buf, const struct kernel_param *kp) { return l2p_get(buf, &bpdu); }

static const struct kernel_param_ops hwonly_ops = { .set = hwonly_set, .get = hwonly_get };
static const struct kernel_param_ops protected_ops = { .set = protected_set, .get = protected_get };
static const struct kernel_param_ops bpdu_ops = { .set = bpdu_set, .get = bpdu_get };
module_param_cb(hwonly, &hwonly_ops, NULL, 0644);
MODULE_PARM_DESC(hwonly, "ports with hardware-only VLANs and the wire VIDs x86 keeps there (0 = untagged, none = whole port), optional =bpdu (e.g. Port3+0,Port6,Port7=bpdu,Port8+0+100-110)");
module_param_cb(protected, &protected_ops, NULL, 0644);
MODULE_PARM_DESC(protected, "protected front ports, comma separated (no forwarding between two of them)");
module_param_cb(bpdu_filter, &bpdu_ops, NULL, 0644);
MODULE_PARM_DESC(bpdu_filter, "front ports x86 sends no STP BPDU (01:80:c2:00:00:00) to, comma separated");

static atomic_long_t stp_seq = ATOMIC_LONG_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(stp_wq);
static struct proc_dir_entry *stp_pde;

/* switchdev_port_attr_set(dev, attr, extack): runs under RTNL in br_set_state, may not sleep here */
static int stp_attr_pre(struct kprobe *kp, struct pt_regs *regs)
{
	const struct switchdev_attr *attr = (const void *)regs_get_kernel_argument(regs, 1);

	if (attr && l2port_stp_wake(attr->id == SWITCHDEV_ATTR_ID_PORT_STP_STATE, attr->u.stp_state)) {
		atomic_long_inc(&stp_seq);
		wake_up_interruptible(&stp_wq);
	}
	return 0;
}

static struct kprobe stp_probe;

static int stp_open(struct inode *inode, struct file *f)
{
	f->private_data = (void *)(atomic_long_read(&stp_seq) - 1);
	return 0;
}

static ssize_t stp_read(struct file *f, char __user *buf, size_t count, loff_t *ppos)
{
	long seq = atomic_long_read(&stp_seq);
	char b[24];
	int n;

	if (!l2port_stp_unread(seq, (long)f->private_data))
		return 0;
	n = scnprintf(b, sizeof(b), "%ld\n", seq);
	if (count < (size_t)n)
		return -EINVAL;
	if (copy_to_user(buf, b, n))
		return -EFAULT;
	f->private_data = (void *)seq;
	return n;
}

static __poll_t stp_poll(struct file *f, poll_table *pt)
{
	poll_wait(f, &stp_wq, pt);
	return l2port_stp_unread(atomic_long_read(&stp_seq), (long)f->private_data) ? EPOLLIN | EPOLLRDNORM : 0;
}

static const struct proc_ops stp_ops = {
	.proc_open = stp_open,
	.proc_read = stp_read,
	.proc_poll = stp_poll,
	.proc_lseek = noop_llseek,
};

static int stp_events_start(void)
{
	int err;

#ifdef NPU_SUB
	stp_pde = proc_create("l2port_stp", 0400, npu_proc_dir, &stp_ops);
#else
	stp_pde = proc_create("xgs_l2port_stp", 0400, NULL, &stp_ops);
#endif
	if (!stp_pde)
		return -ENOMEM;
	/* register_kprobe fills addr; a second start with both addr and symbol_name set is -EINVAL */
	stp_probe = (struct kprobe){ .symbol_name = "switchdev_port_attr_set", .pre_handler = stp_attr_pre };
	err = register_kprobe(&stp_probe);
	if (err) {
		pr_err("l2port: kprobe on switchdev_port_attr_set failed (%d)\n", err);
		proc_remove(stp_pde);
		return err;
	}
	return 0;
}

static void stp_events_stop(void)
{
	unregister_kprobe(&stp_probe);
	/* a waiting reader returns, reads EIO from the removed entry and reopens */
	wake_up_interruptible_all(&stp_wq);
	proc_remove(stp_pde);
}

static int __init xgs_l2port_init(void)
{
	int err;

	err = stp_events_start();
	if (err)
		return err;
	err = nf_register_net_hooks(&init_net, l2p_bridge_ops, ARRAY_SIZE(l2p_bridge_ops));
	if (err) {
		stp_events_stop();
		return err;
	}
	err = register_netdevice_notifier(&l2p_nb);
	if (err) {
		nf_unregister_net_hooks(&init_net, l2p_bridge_ops, ARRAY_SIZE(l2p_bridge_ops));
		stp_events_stop();
		return err;
	}
	rtnl_lock();
	mutex_lock(&cfg_lock);
	loaded = true;
	l2p_bind_all();
	l2p_log();
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
	return 0;
}

static void __exit xgs_l2port_exit(void)
{
	struct l2p_port *e, *t;
	int i;

	stp_events_stop();
	unregister_netdevice_notifier(&l2p_nb);
	nf_unregister_net_hooks(&init_net, l2p_bridge_ops, ARRAY_SIZE(l2p_bridge_ops));
	rtnl_lock();
	mutex_lock(&cfg_lock);
	for (i = 0; i < ARRAY_SIZE(l2p_lists); i++)
		list_for_each_entry_safe(e, t, l2p_lists[i], list) {
			l2p_unbind(e);
			list_del_rcu(&e->list);
			call_rcu(&e->rcu, l2p_free_rcu);
		}
	loaded = false;
	mutex_unlock(&cfg_lock);
	rtnl_unlock();
	rcu_barrier();
	pr_info("l2port: unloaded\n");
}

module_init(xgs_l2port_init);
module_exit(xgs_l2port_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("XGS136 project");
MODULE_DESCRIPTION("XGS136: x86-side switch port roles (hardware-only, protected, BPDU filter, boot default)");
MODULE_VERSION("1");

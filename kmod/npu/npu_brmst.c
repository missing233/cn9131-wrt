// SPDX-License-Identifier: GPL-2.0
/* Per-VLAN STP state tables of the VLAN filtering bridges, readable outside RTNL.
 * Rebuilt after VLAN, STP, MST or filtering changes and published under RCU. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/bitmap.h>
#include <linux/netdevice.h>
#include <linux/netlink.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/rtnetlink.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/switchdev.h>
#include "npu_core.h"

/* struct offsets in the vendor 6.6.116 bridge.ko */
#define V_NDEV_RX_HANDLER_DATA	0x350	/* net_device.rx_handler_data */
#define V_NBP_DEV		0x008	/* net_bridge_port.dev */
#define V_NBP_VLGRP		0x028	/* net_bridge_port.vlgrp */
#define V_BR_VLGRP		0x028	/* net_bridge.vlgrp */
#define V_VG_VLAN_LIST		0x110	/* net_bridge_vlan_group.vlan_list */
#define V_V_VID			0x010	/* net_bridge_vlan.vid */
#define V_V_FLAGS		0x012	/* net_bridge_vlan.flags */
#define V_V_STATE		0x016	/* net_bridge_vlan.state */
#define V_V_VLIST		0x258	/* net_bridge_vlan.vlist */

static inline const void *v_ptr(const void *base, unsigned int off)
{
	return *(const void * const *)((const char *)base + off);
}

struct brmst_port {
	int ifindex;
	DECLARE_BITMAP(fwd, VLAN_N_VID);	/* VIDs forwarding on this port */
};

struct brmst_br {
	int ifindex;
	int n;
	struct brmst_port port[];		/* [0]: the bridge itself */
};

struct brmst_set {
	struct rcu_head rcu;
	int n;
	struct brmst_br *br[];
};

static struct brmst_set __rcu *brmst_cur;	/* written under RTNL */
static struct work_struct brmst_work;
static struct socket *brmst_nl;

/* RTNL. On the bridge only its own VLANs count, not the context entries its ports' VLANs create. */
static void brmst_fill(unsigned long *fwd, const void *vg, bool brentry)
{
	const struct list_head *head = (const void *)((const char *)vg + V_VG_VLAN_LIST), *pos;

	for (pos = head->next; pos != head; pos = pos->next) {
		const char *v = (const char *)pos - V_V_VLIST;

		if (*(const u8 *)(v + V_V_STATE) == BR_STATE_FORWARDING &&
		    (!brentry || (*(const u16 *)(v + V_V_FLAGS) & BRIDGE_VLAN_INFO_BRENTRY)))
			__set_bit(*(const u16 *)(v + V_V_VID) & VLAN_VID_MASK, fwd);
	}
}

static struct brmst_br *brmst_build(struct net_device *br)
{
	struct list_head *iter;
	struct net_device *port;
	struct brmst_br *t;
	const void *vg;
	int n = 1;

	netdev_for_each_lower_dev(br, port, iter)
		n++;
	t = kzalloc(struct_size(t, port, n), GFP_KERNEL);
	if (!t)
		return NULL;
	t->ifindex = br->ifindex;
	t->port[0].ifindex = br->ifindex;
	brmst_fill(t->port[0].fwd, v_ptr(netdev_priv(br), V_BR_VLGRP), true);
	n = 1;
	netdev_for_each_lower_dev(br, port, iter) {
		const void *p = v_ptr(port, V_NDEV_RX_HANDLER_DATA);

		t->port[n].ifindex = port->ifindex;
		/* a bridge.ko of another layout shows here first: its ports stay not forwarding */
		if (v_ptr(p, V_NBP_DEV) != port)
			pr_err_once("brmst: net_bridge_port of %s does not match the vendor layout\n", port->name);
		/* NULL while br_add_if runs: CHANGEUPPER comes before nbp_vlan_init */
		else if ((vg = v_ptr(p, V_NBP_VLGRP)))
			brmst_fill(t->port[n].fwd, vg, false);
		n++;
	}
	t->n = n;
	return t;
}

static void brmst_free_rcu(struct rcu_head *h)
{
	struct brmst_set *s = container_of(h, struct brmst_set, rcu);
	int i;

	for (i = 0; i < s->n; i++)
		kfree(s->br[i]);
	kfree(s);
}

/* RTNL. A failed allocation leaves those bridges without a table: looked up as not forwarding. */
static void brmst_rebuild(void)
{
	struct brmst_set *old = rtnl_dereference(brmst_cur), *s;
	struct net_device *dev;
	int n = 0;

	for_each_netdev(&init_net, dev)
		if (netif_is_bridge_master(dev) && br_vlan_enabled(dev))
			n++;
	s = kzalloc(struct_size(s, br, n), GFP_KERNEL);
	if (s)
		for_each_netdev(&init_net, dev)
			if (netif_is_bridge_master(dev) && br_vlan_enabled(dev) &&
			    (s->br[s->n] = brmst_build(dev)))
				s->n++;
	rcu_assign_pointer(brmst_cur, s);
	if (old)
		call_rcu(&old->rcu, brmst_free_rcu);
}

/* The notifications come before the bridge applies the change (br_mst_set_state,
 * br_mst_vlan_set_msti, br_vlan_filter_toggle), all under RTNL: rebuild once it is released. */
static void brmst_work_fn(struct work_struct *w)
{
	rtnl_lock();
	brmst_rebuild();
	rtnl_unlock();
}

bool npu_brmst_fwd(const struct net_device *br, const struct net_device *port, u16 vid)
{
	const struct brmst_set *s = rcu_dereference(brmst_cur);
	int i, j;

	/* tables are keyed by ifindex, which is per namespace; brnh hooks every namespace */
	if (!s || !net_eq(dev_net(br), &init_net))
		return false;
	for (i = 0; i < s->n; i++) {
		const struct brmst_br *t = s->br[i];

		if (t->ifindex != br->ifindex)
			continue;
		for (j = 0; j < t->n; j++)
			if (t->port[j].ifindex == port->ifindex)
				return test_bit(vid, t->port[j].fwd);
		return false;
	}
	return false;
}

void npu_brmst_sync(struct net_device *br)
{
	const struct brmst_set *s = rtnl_dereference(brmst_cur);
	int i;

	ASSERT_RTNL();
	if (!br_vlan_enabled(br) || !net_eq(dev_net(br), &init_net))
		return;
	for (i = 0; s && i < s->n; i++)
		if (s->br[i]->ifindex == br->ifindex)
			return;
	brmst_rebuild();
}

/* port VLANs, port STP state (MSTI 0 of an MST bridge), MSTI states and membership, MST and VLAN
 * filtering on or off; the chain runs for ports without a switchdev driver too */
static int brmst_switchdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	switch (event) {
	case SWITCHDEV_PORT_OBJ_ADD:
	case SWITCHDEV_PORT_OBJ_DEL:
		if (((struct switchdev_notifier_port_obj_info *)ptr)->obj->id == SWITCHDEV_OBJ_ID_PORT_VLAN)
			schedule_work(&brmst_work);
		break;
	case SWITCHDEV_PORT_ATTR_SET:
		switch (((struct switchdev_notifier_port_attr_info *)ptr)->attr->id) {
		case SWITCHDEV_ATTR_ID_PORT_STP_STATE:
		case SWITCHDEV_ATTR_ID_PORT_MST_STATE:
		case SWITCHDEV_ATTR_ID_VLAN_MSTI:
		case SWITCHDEV_ATTR_ID_BRIDGE_MST:
		case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING:
			schedule_work(&brmst_work);
			break;
		default:
			break;
		}
		break;
	}
	return NOTIFY_DONE;
}
static struct notifier_block brmst_switchdev_nb = { .notifier_call = brmst_switchdev_event };

static int brmst_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (event == NETDEV_CHANGEUPPER)
		dev = ((struct netdev_notifier_changeupper_info *)ptr)->upper_dev;
	else if (event != NETDEV_UNREGISTER)
		return NOTIFY_DONE;
	if (net_eq(dev_net(dev), &init_net) && netif_is_bridge_master(dev) && br_vlan_enabled(dev))
		schedule_work(&brmst_work);
	return NOTIFY_DONE;
}
static struct notifier_block brmst_netdev_nb = { .notifier_call = brmst_netdev_event };

/* RTNLGRP_BRVLAN: a per-VLAN state set over RTM_NEWVLAN has no notifier. The queue is emptied at
 * once: a full one would mark the socket congested and stop further deliveries. */
static void brmst_nl_ready(struct sock *sk)
{
	skb_queue_purge(&sk->sk_receive_queue);
	schedule_work(&brmst_work);
}

static int brmst_nl_open(void)
{
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	int grp = RTNLGRP_BRVLAN, err;

	err = sock_create_kern(&init_net, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE, &brmst_nl);
	if (err)
		return err;
	brmst_nl->sk->sk_data_ready = brmst_nl_ready;
	/* bound: a broadcast skips listeners whose portid equals the sender's 0 */
	err = kernel_bind(brmst_nl, (struct sockaddr *)&sa, sizeof(sa));
	if (!err)
		err = brmst_nl->ops->setsockopt(brmst_nl, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
						KERNEL_SOCKPTR(&grp), sizeof(grp));
	if (err) {
		sock_release(brmst_nl);
		brmst_nl = NULL;
	}
	return err;
}

int npu_brmst_init(void)
{
	int err;

	INIT_WORK(&brmst_work, brmst_work_fn);
	err = brmst_nl_open();
	if (err)
		return err;
	err = register_netdevice_notifier(&brmst_netdev_nb);
	if (err)
		goto out_nl;
	err = register_switchdev_blocking_notifier(&brmst_switchdev_nb);
	if (err)
		goto out_netdev;
	brmst_work_fn(NULL);	/* the bridges that exist already */
	return 0;
out_netdev:
	unregister_netdevice_notifier(&brmst_netdev_nb);
out_nl:
	sock_release(brmst_nl);
	cancel_work_sync(&brmst_work);
	return err;
}

/* after the subsystems stopped: their hooks and probes, the only readers, are gone */
void npu_brmst_exit(void)
{
	struct brmst_set *s;

	unregister_switchdev_blocking_notifier(&brmst_switchdev_nb);
	unregister_netdevice_notifier(&brmst_netdev_nb);
	sock_release(brmst_nl);
	cancel_work_sync(&brmst_work);
	s = rcu_dereference_protected(brmst_cur, 1);
	RCU_INIT_POINTER(brmst_cur, NULL);
	if (s)
		brmst_free_rcu(&s->rcu);
	rcu_barrier();		/* sets replaced earlier are freed by call_rcu */
}

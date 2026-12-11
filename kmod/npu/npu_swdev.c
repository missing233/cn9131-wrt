// SPDX-License-Identifier: GPL-2.0
/* Software-only devices: no NPU path starts or ends there (loopback, veth, a bridge without a
 * hardware port). Rule scope (npu_nft.c) and ruleev's VLAN events ask here. */
#include <linux/netdevice.h>
#include <linux/if_bridge.h>
#include <linux/inetdevice.h>
#include <net/addrconf.h>
#include <net/if_inet6.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include "npu_core.h"

static bool sw_leaf(const struct net_device *dev)
{
	return (dev->flags & IFF_LOOPBACK) || (dev->rtnl_link_ops && !strcmp(dev->rtnl_link_ops->kind, "veth"));
}

static int hw_lower(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return !sw_leaf(dev) && !netif_is_bridge_master(dev);
}

/* rcu held; an empty bridge has no hardware path either */
bool npu_sw_dev(struct net_device *dev)
{
	if (sw_leaf(dev))
		return true;
	return netif_is_bridge_master(dev) && !netdev_walk_all_lower_dev_rcu(dev, hw_lower, NULL);
}

/* rcu held. The devices whose name (zero padded, as nft compares it) starts with the len bytes
 * exist and are all software-only; len 16 is an exact name. */
bool npu_sw_name(const unsigned char *name, unsigned int len)
{
	struct net_device *dev;
	char n[IFNAMSIZ];
	bool any = false;

	if (!len || len > IFNAMSIZ)
		return false;
	for_each_netdev_rcu(&init_net, dev) {
		strncpy(n, dev->name, IFNAMSIZ);
		if (memcmp(n, name, len))
			continue;
		if (!npu_sw_dev(dev))
			return false;
		any = true;
	}
	return any;
}

bool npu_sw_index(unsigned int ifindex)
{
	struct net_device *dev = dev_get_by_index_rcu(&init_net, ifindex);

	return dev && npu_sw_dev(dev);
}

/* prefix length of a contiguous mask, -1 otherwise */
static int mask_len(const unsigned char *m, unsigned int len)
{
	unsigned int i, n = 0;

	for (i = 0; i < len && m[i] == 0xff; i++)
		n += 8;
	if (i == len)
		return n;
	if ((u8)~m[i] & (u8)((u8)~m[i] + 1))
		return -1;
	n += hweight8(m[i]);
	for (i++; i < len; i++)
		if (m[i])
			return -1;
	return n;
}

/* rcu held: the prefix lies inside a subnet configured on a software-only device */
bool npu_sw_addr(u8 family, const unsigned char *addr, const unsigned char *mask, unsigned int len)
{
	struct net_device *dev;
	int plen = mask_len(mask, len);

	if (plen <= 0)
		return false;
	for_each_netdev_rcu(&init_net, dev) {
		if (!npu_sw_dev(dev))
			continue;
		if (family == NFPROTO_IPV4 && len == 4) {
			struct in_device *in = __in_dev_get_rcu(dev);
			const struct in_ifaddr *ifa;
			__be32 a, m;

			memcpy(&a, addr, 4);
			memcpy(&m, mask, 4);
			if (!in)
				continue;
			in_dev_for_each_ifa_rcu(ifa, in)
				if ((m & ifa->ifa_mask) == ifa->ifa_mask && !((a ^ ifa->ifa_local) & ifa->ifa_mask))
					return true;
		} else if (family == NFPROTO_IPV6 && len == 16) {
			struct inet6_dev *idev = __in6_dev_get(dev);
			struct inet6_ifaddr *ifp;
			struct in6_addr a;

			memcpy(&a, addr, 16);
			if (!idev)
				continue;
			list_for_each_entry_rcu(ifp, &idev->addr_list, if_list)
				if (plen >= ifp->prefix_len && ipv6_prefix_equal(&a, &ifp->addr, ifp->prefix_len))
					return true;
		}
	}
	return false;
}

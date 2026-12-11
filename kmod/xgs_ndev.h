/* SPDX-License-Identifier: GPL-2.0 */
/* net_device fields of the vendor 6.6.116 kernel that the kbuild tree lays out differently
 * (vendor dsa_ptr and a larger struct device). Users check dev_addr at load. */
#ifndef XGS_NDEV_H
#define XGS_NDEV_H

#include <linux/netdevice.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/if_macvlan.h>

#define XGS_NDEV_OFF_DEV_ADDR		0x310	/* const unsigned char *dev_addr */
#define XGS_NDEV_OFF_FP_LIFINDEX	0x914	/* int  sfos_ext.fp_ext.fp_lifindex */
#define XGS_NDEV_OFF_OFFLOAD_DIS	0x918	/* bool sfos_ext.fp_ext.offload_disable */
#define XGS_NDEV_OFF_FP_CAPABLE		0x919	/* bool sfos_ext.fp_ext.fp_capable */
#define XGS_NDEV_SIZE			0x940
#define XGS_LIF_NONE			127	/* invalid LIF (max_ifaces 128, real LIFs 0-15) */

static inline const u8 *xgs_dev_addr(const struct net_device *dev)
{
	return *(const u8 * const *)((const char *)dev + XGS_NDEV_OFF_DEV_ADDR);
}
static inline int xgs_fp_lifindex(const struct net_device *dev)
{
	return *(const int *)((const char *)dev + XGS_NDEV_OFF_FP_LIFINDEX);
}
static inline bool xgs_fp_offload_disable(const struct net_device *dev)
{
	return *((const char *)dev + XGS_NDEV_OFF_OFFLOAD_DIS) != 0;
}
static inline bool xgs_fp_capable(const struct net_device *dev)
{
	return *((const char *)dev + XGS_NDEV_OFF_FP_CAPABLE) != 0;
}

/* a front port with its own LIF: PortN, not a VLAN or bond layer */
static inline bool xgs_lif_port(const struct net_device *dev)
{
	return dev->type == ARPHRD_ETHER && !is_vlan_dev(dev) && !netif_is_bond_master(dev) &&
	       xgs_fp_capable(dev) && !xgs_fp_offload_disable(dev) &&
	       xgs_fp_lifindex(dev) >= 0 && xgs_fp_lifindex(dev) < XGS_LIF_NONE;
}

/* The device under a bridge member: the real device of an 802.1Q VLAN device, else the member.
 * A bond is returned as such; its front ports are its slaves (netdev_for_each_lower_dev). NULL for
 * 802.1ad or stacked VLANs. */
static inline struct net_device *xgs_member_lower(struct net_device *dev)
{
	if (!is_vlan_dev(dev))
		return dev;
	if (vlan_dev_vlan_proto(dev) != htons(ETH_P_8021Q))
		return NULL;
	dev = vlan_dev_priv(dev)->real_dev;
	return is_vlan_dev(dev) ? NULL : dev;
}

/* The lower device of a macvlan (not in source mode), NULL for any other device.
 * Vendor macvlan.ko offsets: lowerdev 0x970, mode 0x9b0. */
#define XGS_MACVLAN_OFF_LOWERDEV	0x30
#define XGS_MACVLAN_OFF_MODE		0x70
static inline struct net_device *xgs_macvlan_lower(const struct net_device *dev)
{
	const struct macvlan_dev *v = netdev_priv(dev);

	return netif_is_macvlan(dev) && v->mode != MACVLAN_MODE_SOURCE ? v->lowerdev : NULL;
}

#endif

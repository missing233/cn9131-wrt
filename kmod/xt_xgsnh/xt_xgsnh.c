// SPDX-License-Identifier: GPL-2.0
/*
 * xt_xgsnh: match the next-hop gateway of the route in skb_dst().
 * Valid only in FORWARD, OUTPUT and POSTROUTING.
 */
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <net/route.h>
#include <net/ip6_fib.h>
#include <net/ipv6.h>
#include "xt_xgsnh.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Xtables: match on routed next-hop gateway (XGS136)");
MODULE_ALIAS("ipt_xgsnh");
MODULE_ALIAS("ip6t_xgsnh");

static bool xgsnh_mt4(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_xgsnh_info *info = par->matchinfo;
	const struct rtable *rt = skb_rtable(skb);
	bool hit = rt && rt->rt_gw_family == AF_INET && rt->rt_gw4 == info->gw.ip;

	return hit ^ !!info->invert;
}

static bool xgsnh_mt6(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_xgsnh_info *info = par->matchinfo;
	const struct dst_entry *dst = skb_dst(skb);
	const struct rt6_info *rt = (const struct rt6_info *)dst;
	bool hit = dst && ipv6_addr_equal(&rt->rt6i_gateway, &info->gw.in6);

	return hit ^ !!info->invert;
}

static int xgsnh_check(const struct xt_mtchk_param *par)
{
	const struct xt_xgsnh_info *info = par->matchinfo;

	if (info->invert > 1)
		return -EINVAL;
	return 0;
}

#define XGSNH_HOOKS ((1 << NF_INET_FORWARD) | (1 << NF_INET_LOCAL_OUT) | (1 << NF_INET_POST_ROUTING))

static struct xt_match xgsnh_mt_reg[] __read_mostly = {
	{
		.name       = "xgsnh",
		.revision   = 0,
		.family     = NFPROTO_IPV4,
		.match      = xgsnh_mt4,
		.checkentry = xgsnh_check,
		.matchsize  = sizeof(struct xt_xgsnh_info),
		.hooks      = XGSNH_HOOKS,
		.me         = THIS_MODULE,
	},
	{
		.name       = "xgsnh",
		.revision   = 0,
		.family     = NFPROTO_IPV6,
		.match      = xgsnh_mt6,
		.checkentry = xgsnh_check,
		.matchsize  = sizeof(struct xt_xgsnh_info),
		.hooks      = XGSNH_HOOKS,
		.me         = THIS_MODULE,
	},
};

static int __init xgsnh_mt_init(void)
{
	return xt_register_matches(xgsnh_mt_reg, ARRAY_SIZE(xgsnh_mt_reg));
}

static void __exit xgsnh_mt_exit(void)
{
	xt_unregister_matches(xgsnh_mt_reg, ARRAY_SIZE(xgsnh_mt_reg));
}

module_init(xgsnh_mt_init);
module_exit(xgsnh_mt_exit);

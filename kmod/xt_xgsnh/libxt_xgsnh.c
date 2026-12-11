/* iptables extension: -m xgsnh [!] --gw ADDR (IPv4 / IPv6) */
#include <stdio.h>
#include <string.h>
#include <xtables.h>
#include "xt_xgsnh.h"

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#endif

enum { O_GW = 0 };

static const struct xt_option_entry xgsnh_opts[] = {
	{.name = "gw", .id = O_GW, .type = XTTYPE_HOST, .flags = XTOPT_MAND | XTOPT_INVERT},
	XTOPT_TABLEEND,
};

static void xgsnh_help(void)
{
	printf("xgsnh match options:\n[!] --gw address    routed next-hop gateway equals address\n");
}

static void xgsnh_parse(struct xt_option_call *cb)
{
	struct xt_xgsnh_info *info = cb->data;

	xtables_option_parse(cb);
	memcpy(&info->gw, &cb->val.haddr, sizeof(info->gw));
	info->invert = cb->invert ? 1 : 0;
}

static void xgsnh_save4(const void *ip, const struct xt_entry_match *m)
{
	const struct xt_xgsnh_info *info = (const void *)m->data;

	printf("%s --gw %s", info->invert ? " !" : "", xtables_ipaddr_to_numeric(&info->gw.in));
}

static void xgsnh_print4(const void *ip, const struct xt_entry_match *m, int numeric)
{
	printf(" xgsnh");
	xgsnh_save4(ip, m);
}

static void xgsnh_save6(const void *ip, const struct xt_entry_match *m)
{
	const struct xt_xgsnh_info *info = (const void *)m->data;

	printf("%s --gw %s", info->invert ? " !" : "", xtables_ip6addr_to_numeric(&info->gw.in6));
}

static void xgsnh_print6(const void *ip, const struct xt_entry_match *m, int numeric)
{
	printf(" xgsnh");
	xgsnh_save6(ip, m);
}

static struct xtables_match xgsnh_mt_reg[] = {
	{
		.family        = NFPROTO_IPV4,
		.name          = "xgsnh",
		.revision      = 0,
		.version       = XTABLES_VERSION,
		.size          = XT_ALIGN(sizeof(struct xt_xgsnh_info)),
		.userspacesize = XT_ALIGN(sizeof(struct xt_xgsnh_info)),
		.help          = xgsnh_help,
		.x6_parse      = xgsnh_parse,
		.print         = xgsnh_print4,
		.save          = xgsnh_save4,
		.x6_options    = xgsnh_opts,
	},
	{
		.family        = NFPROTO_IPV6,
		.name          = "xgsnh",
		.revision      = 0,
		.version       = XTABLES_VERSION,
		.size          = XT_ALIGN(sizeof(struct xt_xgsnh_info)),
		.userspacesize = XT_ALIGN(sizeof(struct xt_xgsnh_info)),
		.help          = xgsnh_help,
		.x6_parse      = xgsnh_parse,
		.print         = xgsnh_print6,
		.save          = xgsnh_save6,
		.x6_options    = xgsnh_opts,
	},
};

static void __attribute__((constructor)) xgsnh_init(void)
{
	xtables_register_matches(xgsnh_mt_reg, ARRAY_SIZE(xgsnh_mt_reg));
}

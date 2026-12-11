/* SPDX-License-Identifier: GPL-2.0 */
/* xt_xgsnh: match on the next-hop gateway after routing */
#ifndef _XT_XGSNH_H
#define _XT_XGSNH_H
#include <linux/types.h>
#include <linux/netfilter.h>

struct xt_xgsnh_info {
	union nf_inet_addr gw;  /* expected next-hop gateway */
	__u8 invert;            /* 1 = invert */
	__u8 pad[7];
};
#endif

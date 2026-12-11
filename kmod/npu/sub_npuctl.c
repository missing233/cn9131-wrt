// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem npuctl = xgs_npuctl. The mv_giu_drv functions are bound with symbol_get at
 * start, not at insmod: mv_giu_drv loads later. */
#include <linux/module.h>
#include <linux/netdevice.h>

struct agnic_inband_mng_msg_params;
static int (*npu_p_agnic_register_custom)(struct net_device *netdev, u8 id, void *arg,
		void (*recv_custom_msg_cb)(void *arg, u8 code, u64 cookie, void *msg, u16 len));
static int (*npu_p_agnic_send_custom_msg)(struct net_device *netdev,
		struct agnic_inband_mng_msg_params *msg);
#define agnic_register_custom (*npu_p_agnic_register_custom)
#define agnic_send_custom_msg (*npu_p_agnic_send_custom_msg)
#define NPU_SUB npuctl
#include "npu_sub.h"
#include "../xgs_npuctl/xgs_npuctl.c"

static void npu_npuctl_put(void)
{
	if (npu_p_agnic_register_custom)
		__symbol_put("agnic_register_custom");
	if (npu_p_agnic_send_custom_msg)
		__symbol_put("agnic_send_custom_msg");
	npu_p_agnic_register_custom = NULL;
	npu_p_agnic_send_custom_msg = NULL;
}

/* References stay held until stop; a start whose init failed keeps them for the next start. */
static int npu_npuctl_precheck(char *why, size_t len)
{
	if (!npu_p_agnic_register_custom)
		npu_p_agnic_register_custom = (typeof(npu_p_agnic_register_custom))__symbol_get("agnic_register_custom");
	if (!npu_p_agnic_send_custom_msg)
		npu_p_agnic_send_custom_msg = (typeof(npu_p_agnic_send_custom_msg))__symbol_get("agnic_send_custom_msg");
	if (npu_p_agnic_register_custom && npu_p_agnic_send_custom_msg)
		return 0;
	npu_npuctl_put();
	snprintf(why, len, "agnic_register_custom/agnic_send_custom_msg not available (mv_giu_drv not loaded, or without GPL exports)");
	return -ENOENT;
}

NPU_SUBSYS_DEFINE(.precheck = npu_npuctl_precheck, .pre_stop = npu_npuctl_put);

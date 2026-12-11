// SPDX-License-Identifier: GPL-2.0
#define NPU_SUB nhkeep
#include "npu_sub.h"
#include "../xgs_nhkeep/xgs_nhkeep.c"
static void nhkeep_pre_start(void)
{
	memset(&refresh_probe, 0, sizeof(refresh_probe));
	refresh_probe.symbol_name = "fp2sp_ct_refresh_acct_pkts";
	refresh_probe.pre_handler = refresh_pre;
	memset(&wake_probe, 0, sizeof(wake_probe));
	wake_probe.kp.symbol_name = "__neigh_event_send";
	wake_probe.entry_handler = wake_entry;
	wake_probe.handler = wake_ret;
	wake_probe.data_size = sizeof(struct neighbour *);
	wake_probe.maxactive = 64;
	memset(&resync_probe, 0, sizeof(resync_probe));
	resync_probe.kp.symbol_name = "sp_dev_set_offload";
	resync_probe.entry_handler = resync_entry;
	resync_probe.handler = resync_ret;
	resync_probe.data_size = sizeof(struct resync_arg);
	resync_probe.maxactive = 16;
}
NPU_SUBSYS_DEFINE(.pre_start = nhkeep_pre_start);

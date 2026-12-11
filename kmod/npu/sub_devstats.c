// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem devstats: NPU-forwarded traffic on bridge, PPP and tunnel device counters. */
#define NPU_SUB devstats
#include "npu_sub.h"
#include "../xgs_devstats/xgs_devstats.c"
static void devstats_pre_start(void)
{
	memset(&report_probe, 0, sizeof(report_probe));
	report_probe.symbol_name = "nf_ct_offload_acct_updates";
	report_probe.pre_handler = ds_report;
}

static int devstats_status(char *buf, size_t len)
{
	return scnprintf(buf, len, "tracked=%u ppp=%d", tracked, ppp_add != NULL);
}

NPU_SUBSYS_DEFINE(.pre_start = devstats_pre_start, .status = devstats_status);

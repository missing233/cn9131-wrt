// SPDX-License-Identifier: GPL-2.0
#define NPU_SUB bondnh
#include "npu_sub.h"
#include "../xgs_bondnh/xgs_bondnh.c"
static void bondnh_pre_start(void)
{
	memset(&copy_probe, 0, sizeof(copy_probe));
	copy_probe.symbol_name = "sp_nhop_copy_ct";
	copy_probe.pre_handler = copy_pre;
}
NPU_SUBSYS_DEFINE(.pre_start = bondnh_pre_start);

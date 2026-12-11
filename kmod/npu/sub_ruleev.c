// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem ruleev = ruleev (rule changes advance the policy revision). Its probes are
 * initialised when they are registered, so a restart needs no reset. */
#define NPU_SUB ruleev
#include "npu_sub.h"
#include "../xgs_ruleev/xgs_ruleev.c"

/* the offload gate and the policy revision live in sp2fp/sfos_hooks: both must be loaded */
static int npu_ruleev_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

NPU_SUBSYS_DEFINE(.precheck = npu_ruleev_precheck);

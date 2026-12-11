// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem fwdct = fwdct (FORWARD hook sets UST FORWARD_CT). */
#define NPU_SUB fwdct
#include "npu_sub.h"
#include "../xgs_fwdct/xgs_fwdct.c"

NPU_SUBSYS_DEFINE();

// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem hwdom = hwdom (bridge hwdom / offload_fwd_mark for asic-hardware+cpu). */
#define NPU_SUB hwdom
#include "npu_sub.h"
#include "../xgs_hwdom/xgs_hwdom.c"

NPU_SUBSYS_DEFINE();

// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem sfpm = sfpm (native ethtool -m for PortF1/F2). */
#define NPU_SUB sfpm
#include "npu_sub.h"
#include "../xgs_sfpm/xgs_sfpm.c"

NPU_SUBSYS_DEFINE();

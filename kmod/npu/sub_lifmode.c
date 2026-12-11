// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem lifmode = lifmode (NPU LIF forwarding mode follows bridge membership). */
#define NPU_SUB lifmode
#include "npu_sub.h"
#include "../xgs_lifmode/xgs_lifmode.c"

NPU_SUBSYS_DEFINE();

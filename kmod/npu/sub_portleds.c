// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem portleds = portleds (front port link/activity lamps as LED class devices). */
#define NPU_SUB portleds
#include "npu_sub.h"
#include "../xgs_portleds/xgs_portleds.c"

NPU_SUBSYS_DEFINE();

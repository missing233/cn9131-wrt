// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem leds = leds (front status lamp). */
#define NPU_SUB leds
#include "npu_sub.h"
#include "../xgs_leds/xgs_leds.c"

NPU_SUBSYS_DEFINE();

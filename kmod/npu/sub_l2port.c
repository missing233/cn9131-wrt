// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem l2port = l2port (x86-side port roles: hardware-only, protected, boot default). */
#define NPU_SUB l2port
#include "npu_sub.h"
#include "../xgs_l2port/xgs_l2port.c"

NPU_SUBSYS_DEFINE();

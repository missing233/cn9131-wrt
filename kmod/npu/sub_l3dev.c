// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem l3dev = l3dev (netifd layer-3 WAN devices: ingress redirect and NPU next hop).
 * Interfaces: /proc/npu/l3dev/{status,devs}, /sys/kernel/npu/l3dev/{bind,...}; ipsec_nat_leaks on its
 * /proc/npu/status line. */
#define NPU_SUB l3dev
#include "npu_sub.h"
#include "../xgs_l3dev/xgs_l3dev.c"

NPU_SUBSYS_DEFINE(.status = l3dev_npu_status);
